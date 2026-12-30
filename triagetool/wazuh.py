"""Wazuh SIEM / Sysmon / FIM / Rootcheck alert ingestion.

Parses Wazuh JSON envelopes into structured case telemetry events (with SHA-256
deduplication, optional rule ignore-list, and raw-JSON evidence preservation)
and routes ONLY extracted actionable observables (commands, files/hashes,
network IOCs) through TriageTool's scoring pipeline — never scoring the alert
wrapper text as a fake `.txt` script artifact.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import threading
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from .analyzers.utils import extract_iocs
from .config import RuntimeConfig, category_weight
from .models.signals import ArtifactBundle, Signal
from .pipeline import triage_bytes, triage_indicator
from .scoring.engine import (
    apply_guardrails,
    compute_confidence,
    compute_risk_score,
    confidence_label,
    recommended_action,
    verdict_from_score,
)
from .scoring.recursive import score_tree
from .storage import HistoryStore

_SHA256_RE = re.compile(r"\b([a-fA-F0-9]{64})\b")
_MD5_LABELED_RE = re.compile(r"(?i)\bMD5=([a-f0-9]{32})\b")
_MD5_RE = re.compile(r"\b([a-fA-F0-9]{32})\b")
_URL_RE = re.compile(r"https?://[^\s'\"<>)\]]{4,220}", re.IGNORECASE)
_SYSLOG_TS_PREFIX_RE = re.compile(
    r"^(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+)"
)
_INLINE_ISO_TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b")
_INLINE_SYSLOG_TS_RE = re.compile(r"\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b")
_PID_BRACKET_RE = re.compile(r"\[\d+\]")
_SENSITIVE_FIM_RE = re.compile(
    r"(?i)(?:/etc/(?:passwd|shadow|sudoers|crontab|cron\.|ld\.so|rc\.local|systemd/system|ssh/sshd_config)|"
    r"\.ssh/authorized_keys|/tmp/|/dev/shm/|\\Windows\\System32\\|\\AppData\\Roaming\\|\\Start Menu\\Programs\\Startup\\)"
)
_PRIV_CMD_RE = re.compile(
    r"(?i)(?:/etc/shadow|/etc/sudoers|authorized_keys|\bvisudo\b|\bchmod\s+[0-7]*[467][0-7]{2}\b|\bchmod\s+\+s\b|"
    r"\buseradd\b|\busermod\b|\bpasswd\b|\biptables\s+-F\b|\bnc\s+-e\b|\b(?:curl|wget)\b[^\n|]*\|\s*(?:ba)?sh\b)"
)
_WAZUH_CASE_LOCK = threading.Lock()


_LAN_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("fc00::/7"),
)


def _is_valid_ip(val: str) -> bool:
    try:
        ipaddress.ip_address(val.strip())
        return True
    except ValueError:
        return False


def _is_external_ip(val: str) -> bool:
    try:
        ip = ipaddress.ip_address(val.strip())
    except ValueError:
        return False
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return False
    return not any(ip in net for net in _LAN_NETS)


def _is_internal_ip(val: str) -> bool:
    try:
        ip = ipaddress.ip_address(val.strip())
    except ValueError:
        return False
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return False
    return any(ip in net for net in _LAN_NETS)


def _as_str_list(val: Any) -> List[str]:
    if isinstance(val, list):
        return [str(x).strip() for x in val if str(x).strip()]
    if isinstance(val, str) and val.strip():
        return [val.strip()]
    return []


def ignored_wazuh_rules(cfg: Optional[RuntimeConfig] = None) -> set[str]:
    """Parse configured comma/space-separated noisy rule IDs (e.g. WAZUH_IGNORED_RULES=510,516)."""
    raw = os.environ.get("WAZUH_IGNORED_RULES")
    if raw is None and cfg is not None:
        raw = str(getattr(cfg, "wazuh_ignored_rules", "") or "")
    if not raw:
        return set()
    return {tok.strip() for tok in re.split(r"[\s,;]+", str(raw)) if tok.strip()}


def parse_wazuh_alert(alert: Dict[str, Any]) -> Dict[str, Any]:
    """Extract normalized host, rule, auth/execution, FIM/rootcheck telemetry, and IOCs from a Wazuh JSON alert."""
    agent = alert.get("agent") if isinstance(alert.get("agent"), dict) else {}
    rule = alert.get("rule") if isinstance(alert.get("rule"), dict) else {}
    data = alert.get("data") if isinstance(alert.get("data"), dict) else {}
    syscheck = alert.get("syscheck") if isinstance(alert.get("syscheck"), dict) else {}
    rootcheck = alert.get("rootcheck") if isinstance(alert.get("rootcheck"), dict) else {}

    win = data.get("win") if isinstance(data.get("win"), dict) else {}
    evdata = win.get("eventdata") if isinstance(win.get("eventdata"), dict) else {}
    winsys = win.get("system") if isinstance(win.get("system"), dict) else {}

    agent_id = str(agent.get("id") or "").strip()
    agent_name = str(agent.get("name") or "unknown-agent").strip()
    agent_ip = str(agent.get("ip") or "").strip()

    rule_id = str(rule.get("id") or "").strip()
    try:
        rule_level = int(rule.get("level") or 0)
    except (TypeError, ValueError):
        rule_level = 0
    rule_desc = str(rule.get("description") or "Wazuh Alert").strip()
    rule_groups = _as_str_list(rule.get("groups"))

    mitre_raw = rule.get("mitre") if isinstance(rule.get("mitre"), dict) else {}
    mitre_ids = _as_str_list(mitre_raw.get("id"))
    mitre_tactics = _as_str_list(mitre_raw.get("tactic"))
    mitre_techniques = _as_str_list(mitre_raw.get("technique"))
    rule_mitre: Dict[str, List[str]] = {}
    if mitre_ids:
        rule_mitre["id"] = mitre_ids
    if mitre_tactics:
        rule_mitre["tactic"] = mitre_tactics
    if mitre_techniques:
        rule_mitre["technique"] = mitre_techniques

    event_id = str(winsys.get("eventID") or "").strip()
    srcuser = str(data.get("srcuser") or "").strip()
    dstuser = str(data.get("dstuser") or "").strip()
    username = str(
        evdata.get("user")
        or evdata.get("targetUserName")
        or dstuser
        or srcuser
        or ""
    ).strip()
    users: List[str] = []
    for u in (username, srcuser, dstuser):
        if u and u.lower() not in {x.lower() for x in users}:
            users.append(u)

    command_line = str(
        evdata.get("commandLine")
        or data.get("command")
        or data.get("commandLine")
        or data.get("cmd")
        or ""
    ).strip()
    syscheck_path = str(syscheck.get("path") or "").strip()
    image = str(evdata.get("image") or evdata.get("targetFilename") or syscheck_path or "").strip()
    file_path = syscheck_path or str(evdata.get("targetFilename") or "").strip() or image
    parent_image = str(evdata.get("parentImage") or "").strip()
    target_object = str(evdata.get("targetObject") or "").strip()
    rootcheck_title = str(rootcheck.get("title") or data.get("title") or "").strip()
    full_log = str(alert.get("full_log") or "").strip()
    timestamp = str(alert.get("timestamp") or "").strip()

    # Extract hashes (FIM syscheck or Sysmon Hashes="SHA256=...,MD5=...,IMPHASH=...")
    sys_hashes = str(evdata.get("hashes") or "")
    sha256 = str(syscheck.get("sha256_after") or "").strip().lower()
    if not _SHA256_RE.fullmatch(sha256):
        sha256_m = _SHA256_RE.search(sys_hashes)
        sha256 = sha256_m.group(1).lower() if sha256_m else ""

    md5 = str(syscheck.get("md5_after") or "").strip().lower()
    if not _MD5_RE.fullmatch(md5):
        md5_m = _MD5_LABELED_RE.search(sys_hashes)
        if md5_m:
            md5 = md5_m.group(1).lower()
        elif "=" not in sys_hashes:
            bare = _MD5_RE.search(sys_hashes)
            md5 = bare.group(1).lower() if bare else ""
        else:
            md5 = ""

    # Extract network indicators (explicit Wazuh fields + full_log/command_line IOCs)
    srcip = str(data.get("srcip") or evdata.get("sourceIp") or "").strip()
    dstip = str(data.get("dstip") or evdata.get("destinationIp") or "").strip()
    log_iocs = extract_iocs(f"{command_line}\n{full_log}")

    raw_ips = [
        str(x).strip()
        for x in (srcip, dstip, evdata.get("destinationIp"), *(log_iocs.get("ips") or []))
        if x and _is_valid_ip(str(x).strip())
    ]
    external_ips = sorted({ip for ip in raw_ips if _is_external_ip(ip) and ip != agent_ip})
    internal_ips = sorted({ip for ip in raw_ips if _is_internal_ip(ip)})

    raw_urls = [u.rstrip(".,;:'\")]} ") for u in _URL_RE.findall(f"{command_line}\n{full_log}")]
    urls = sorted({u for u in raw_urls if len(u) >= 10})[:10]

    agent_name_low = agent_name.lower()
    domain_candidates = [
        evdata.get("queryName"),
        evdata.get("destinationHostname"),
        *(log_iocs.get("domains") or []),
    ]
    domains = sorted({
        str(x).strip().rstrip(".").lower()
        for x in domain_candidates
        if x
        and "." in str(x)
        and str(x).strip().lower() != agent_name_low
        and not str(x).strip().lower().endswith((".local", ".arpa", ".lan", ".internal"))
    })[:10]

    return {
        "alert_id": str(alert.get("id") or ""),
        "timestamp": timestamp,
        "agent_id": agent_id,
        "agent_name": agent_name,
        "agent_ip": agent_ip,
        "rule_id": rule_id,
        "rule_level": rule_level,
        "rule_description": rule_desc,
        "rule_groups": rule_groups,
        "rule_mitre": rule_mitre,
        "mitre_ids": mitre_ids,
        "mitre_tactics": mitre_tactics,
        "mitre_techniques": mitre_techniques,
        "sysmon_event_id": event_id,
        "username": username,
        "srcuser": srcuser,
        "dstuser": dstuser,
        "users": users,
        "srcip": srcip,
        "dstip": dstip,
        "image": image,
        "syscheck_path": syscheck_path,
        "file_path": file_path,
        "command_line": command_line,
        "parent_image": parent_image,
        "target_object": target_object,
        "rootcheck_title": rootcheck_title,
        "sha256": sha256,
        "md5": md5,
        "external_ips": external_ips,
        "internal_ips": internal_ips,
        "domains": domains,
        "urls": urls,
        "full_log": full_log[:2000],
    }


def _normalize_log_for_fingerprint(log: str) -> str:
    """Strip leading syslog/ISO timestamps and bracketed PIDs (`[12345]`) before hashing."""
    txt = _SYSLOG_TS_PREFIX_RE.sub("", str(log or "").strip())
    txt = _INLINE_ISO_TS_RE.sub("", txt)
    txt = _INLINE_SYSLOG_TS_RE.sub("", txt)
    txt = _PID_BRACKET_RE.sub("", txt)
    return re.sub(r"\s+", " ", txt).strip()


def compute_case_correlation_key(parsed: Dict[str, Any]) -> str:
    """Build the Case correlation key: `{agent_id}:{first_mitre_id}`, else `{agent_id}:rule:{rule_id}`."""
    agent_key = (
        str(parsed.get("agent_id") or "").strip()
        or str(parsed.get("agent_name") or "unknown-agent").strip().lower()
    )
    mitre_ids = [str(m).strip().upper() for m in (parsed.get("mitre_ids") or []) if str(m).strip()]
    if mitre_ids:
        return f"{agent_key}:{mitre_ids[0]}"
    rule_id = str(parsed.get("rule_id") or "unknown").strip()
    return f"{agent_key}:rule:{rule_id}"


def compute_alert_fingerprint(parsed: Dict[str, Any]) -> str:
    """Compute a normalized SHA-256 fingerprint excluding timestamp, alert.id, and bracketed PIDs.

    Hashes `agent.id`, `rule.id`, `data.srcuser`, `data.dstuser`, `data.srcip`, and normalized `full_log`
    (falling back to normalized command/file/hash/rootcheck detail only when `full_log` is empty).
    """
    norm_log = _normalize_log_for_fingerprint(str(parsed.get("full_log") or ""))
    if not norm_log:
        fallback_bits = [
            _PID_BRACKET_RE.sub("", str(parsed.get("command_line") or "").strip()),
            str(parsed.get("syscheck_path") or "").strip(),
            str(parsed.get("sha256") or "").strip().lower(),
            str(parsed.get("md5") or "").strip().lower(),
            str(parsed.get("rootcheck_title") or "").strip(),
            str(parsed.get("dstip") or "").strip(),
        ]
        norm_log = "|".join(b for b in fallback_bits if b)
    agent_ident = (
        str(parsed.get("agent_id") or "").strip()
        or str(parsed.get("agent_name") or "").strip().lower()
    )
    parts = [
        agent_ident,
        str(parsed.get("rule_id") or "").strip(),
        str(parsed.get("srcuser") or "").strip().lower(),
        str(parsed.get("dstuser") or "").strip().lower(),
        str(parsed.get("srcip") or "").strip(),
        norm_log[:600],
    ]
    return hashlib.sha256("\x1f".join(parts).encode("utf-8", errors="replace")).hexdigest()


def extract_wazuh_observables(parsed: Dict[str, Any]) -> List[Tuple[str, str, Dict[str, Any]]]:
    """Return deduplicated actionable observables to score — never a raw alert `.txt` wrapper.

    Returns a list of ``(artifact_kind, value, extra_meta)`` tuples where ``artifact_kind``
    is one of ``command``, ``hash``, ``file``, ``url``, ``domain``, ``ip``.
    """
    obs: List[Tuple[str, str, Dict[str, Any]]] = []
    seen: set[Tuple[str, str]] = set()

    def _add(kind: str, val: str, meta: Optional[Dict[str, Any]] = None) -> None:
        v = (val or "").strip()
        if not v:
            return
        key = (kind, v.lower() if kind in {"hash", "domain", "ip"} else v)
        if key not in seen:
            seen.add(key)
            obs.append((kind, v, meta or {}))

    if parsed.get("command_line"):
        _add(
            "command",
            str(parsed["command_line"]),
            {
                "image": parsed.get("image") or "",
                "parent_image": parsed.get("parent_image") or "",
                "username": parsed.get("username") or "",
                "srcuser": parsed.get("srcuser") or "",
                "dstuser": parsed.get("dstuser") or "",
            },
        )

    if parsed.get("sha256"):
        _add("hash", str(parsed["sha256"]), {"file_path": parsed.get("file_path") or ""})
    elif parsed.get("md5"):
        _add("hash", str(parsed["md5"]), {"file_path": parsed.get("file_path") or ""})
    elif parsed.get("syscheck_path"):
        _add("file", str(parsed["syscheck_path"]), {"file_path": str(parsed["syscheck_path"])})

    url_hosts: set[str] = set()
    for u in (parsed.get("urls") or [])[:3]:
        _add("url", str(u))
        try:
            h = (urlparse(str(u)).hostname or "").lower()
            if h:
                url_hosts.add(h)
        except ValueError:
            pass

    for d in (parsed.get("domains") or [])[:3]:
        if str(d).lower() not in url_hosts:
            _add("domain", str(d))

    for ip in (parsed.get("external_ips") or [])[:3]:
        _add("ip", str(ip))

    return obs


def _rescore_result_dict(result_dict: Dict[str, Any], *, scoring_mode: str) -> Dict[str, Any]:
    existing = [
        Signal(
            signal_id=str(s.get("signal_id", "")),
            category=str(s.get("category", "anomaly")),
            source=str(s.get("source", "")),
            title=str(s.get("title", "")),
            description=str(s.get("description", "")),
            severity=float(s.get("severity", 0.0)),
            weight=float(s.get("weight", 0.5)),
            reliability=float(s.get("reliability", 0.7)),
            direction=str(s.get("direction", "neutral")),
            evidence_ref=str(s.get("evidence_ref", "")),
            metadata=dict(s.get("metadata") or {}),
        )
        for s in (result_dict.get("signals") or [])
    ]
    att = list(result_dict.get("analyzers_attempted") or [])
    succ = list(result_dict.get("analyzers_succeeded") or [])
    raw_risk = compute_risk_score(existing, scoring_mode=scoring_mode)
    final_risk, guardrails = apply_guardrails(existing, raw_risk, scoring_mode=scoring_mode)
    conf, cov, agr, mean_rel = compute_confidence(existing, att, succ)
    result_dict["signals"] = [s.to_dict() for s in existing]
    result_dict["own_risk_score"] = round(final_risk, 2)
    result_dict["risk_score"] = round(final_risk, 2)
    result_dict["confidence"] = round(conf, 4)
    result_dict["own_confidence"] = round(conf, 4)
    result_dict["verdict"] = verdict_from_score(final_risk)
    result_dict["confidence_label"] = confidence_label(conf)
    result_dict["guardrails_triggered"] = guardrails
    result_dict["recommended_action"] = recommended_action(final_risk, conf, guardrails)
    result_dict["confidence_breakdown"] = {
        "coverage": round(cov, 4),
        "agreement": round(agr, 4),
        "mean_reliability": round(mean_rel, 4),
    }
    return result_dict


def _apply_wazuh_context(result_dict: Dict[str, Any], parsed: Dict[str, Any], *, scoring_mode: str) -> Dict[str, Any]:
    """Attach Wazuh alert metadata + deterministic Wazuh rule signal and re-score."""
    meta = result_dict.setdefault("metadata", {})
    meta["wazuh_alert"] = parsed
    iocs = meta.setdefault("iocs", {})
    if parsed.get("sha256"):
        iocs["sha256"] = sorted(set(iocs.get("sha256") or []) | {parsed["sha256"]})
    if parsed.get("md5"):
        iocs["md5"] = sorted(set(iocs.get("md5") or []) | {parsed["md5"]})
    if parsed.get("domains"):
        iocs["domains"] = sorted(set(iocs.get("domains") or []) | set(parsed["domains"]))[:25]
    if parsed.get("external_ips"):
        iocs["ips"] = sorted(set(iocs.get("ips") or []) | set(parsed["external_ips"]))[:25]
    if parsed.get("urls"):
        iocs["urls"] = sorted(set(iocs.get("urls") or []) | set(parsed["urls"]))[:25]

    lvl = int(parsed.get("rule_level") or 0)
    if lvl >= 7:
        sev = 0.80 if lvl >= 12 else (0.68 if lvl >= 10 else 0.52)
        atype = str(result_dict.get("artifact_type") or "unknown")
        sigs = list(result_dict.get("signals") or [])
        sig_id = f"wazuh:{parsed['rule_id'] or 'alert'}"
        if not any(s.get("signal_id") == sig_id for s in sigs):
            sigs.append(
                Signal(
                    signal_id=sig_id,
                    category="behavioral",
                    source="wazuh_siem",
                    title=f"Wazuh Rule {parsed['rule_id']} (Level {lvl}): {parsed['rule_description'][:90]}",
                    description=f"Agent {parsed['agent_name']} ({parsed['agent_ip'] or 'n/a'})"
                    + (f" • User: {parsed['username']}" if parsed.get("username") else "")
                    + (f" • Image: {parsed['image']}" if parsed.get("image") else ""),
                    severity=sev,
                    weight=category_weight(atype, "behavioral"),
                    reliability=0.84,
                    direction="malicious",
                    evidence_ref=f"wazuh:rule:{parsed['rule_id']}",
                    metadata={"wazuh_rule_level": lvl, "mitre_ids": parsed.get("mitre_ids") or []},
                ).to_dict()
            )
            result_dict["signals"] = sigs
        att = list(result_dict.get("analyzers_attempted") or [])
        succ = list(result_dict.get("analyzers_succeeded") or [])
        if "wazuh_siem" not in att:
            att.append("wazuh_siem")
        if "wazuh_siem" not in succ:
            succ.append("wazuh_siem")
        result_dict["analyzers_attempted"] = att
        result_dict["analyzers_succeeded"] = succ
        return _rescore_result_dict(result_dict, scoring_mode=scoring_mode)
    return result_dict


def _triage_command_observable(
    cmd: str,
    parsed: Dict[str, Any],
    cfg: RuntimeConfig,
    extra_meta: Dict[str, Any],
) -> Dict[str, Any]:
    """Run a command line through TriageTool's script/deobfuscator/IOC analyzers and classify as `command`."""
    is_win = bool(
        parsed.get("sysmon_event_id")
        or any(tok in cmd.lower() for tok in ("powershell", "cmd.exe", "wscript", "cscript", "mshta", "rundll32", "regsvr32", "certutil"))
        or "windows" in {g.lower() for g in (parsed.get("rule_groups") or [])}
    )
    virt_name = "command.ps1" if is_win else "command.sh"
    res = triage_bytes(cmd.encode("utf-8", errors="replace"), filename=virt_name, cfg=cfg)
    rd = res.to_dict()
    cmd_hash = hashlib.sha256(cmd.encode("utf-8", errors="replace")).hexdigest()
    rd["artifact_id"] = f"command:{cmd_hash[:24]}"
    rd["artifact_type"] = "command"
    rd["display_name"] = cmd if len(cmd) <= 140 else (cmd[:137] + "...")
    meta = rd.setdefault("metadata", {})
    meta["command_line"] = cmd
    meta["execution_context"] = {k: v for k, v in extra_meta.items() if v}

    # Add privileged Linux/Unix command heuristic if matched and not already present
    m_priv = _PRIV_CMD_RE.search(cmd)
    if m_priv:
        sigs = list(rd.get("signals") or [])
        sig_id = f"{rd['artifact_id'][:12]}:priv_cmd"
        if not any(s.get("signal_id") == sig_id for s in sigs):
            sigs.append(
                Signal(
                    signal_id=sig_id,
                    category="behavioral",
                    source="static_script",
                    title=f"Sensitive Privileged Command Token ({m_priv.group(0)})",
                    description=f"Command line references sensitive system credential/privilege path or execution pattern: {cmd[:160]}",
                    severity=0.74,
                    weight=category_weight("command", "behavioral"),
                    reliability=0.84,
                    direction="malicious",
                    evidence_ref="command:privileged_token",
                ).to_dict()
            )
            rd["signals"] = sigs
            rd = _rescore_result_dict(rd, scoring_mode=cfg.scoring_mode)

    return _apply_wazuh_context(rd, parsed, scoring_mode=cfg.scoring_mode)


def _triage_file_observable(
    file_path: str,
    parsed: Dict[str, Any],
    cfg: RuntimeConfig,
) -> Dict[str, Any]:
    """Classify and score a file path observable (e.g. FIM syscheck.path without hash)."""
    path_hash = hashlib.sha256(file_path.encode("utf-8", errors="replace")).hexdigest()
    bundle = ArtifactBundle(
        artifact_id=f"file:{path_hash[:24]}",
        artifact_type="file",
        display_name=file_path if len(file_path) <= 140 else (file_path[:137] + "...") ,
        metadata={"file_path": file_path},
    )
    bundle.mark_attempted("wazuh_siem")
    m_sens = _SENSITIVE_FIM_RE.search(file_path)
    if m_sens:
        bundle.add_signal(
            Signal(
                signal_id=f"{bundle.artifact_id[:12]}:sensitive_path",
                category="behavioral",
                source="wazuh_siem",
                title=f"Sensitive System / Persistence Path Modified ({m_sens.group(0)})",
                description=f"File Integrity Monitoring reported activity on sensitive path: {file_path}",
                severity=0.72,
                weight=category_weight("file", "behavioral"),
                reliability=0.85,
                direction="malicious",
                evidence_ref=f"fim:{file_path}",
            )
        )
    bundle.mark_succeeded("wazuh_siem")
    res = score_tree(bundle, max_depth=cfg.max_depth, scoring_mode=cfg.scoring_mode)
    return _apply_wazuh_context(res.to_dict(), parsed, scoring_mode=cfg.scoring_mode)


def _triage_observable(
    kind: str,
    value: str,
    extra_meta: Dict[str, Any],
    parsed: Dict[str, Any],
    cfg: RuntimeConfig,
) -> Dict[str, Any]:
    if kind == "command":
        return _triage_command_observable(value, parsed, cfg, extra_meta)
    if kind == "file":
        return _triage_file_observable(value, parsed, cfg)
    # hash, url, domain, ip -> standard indicator pipeline
    res = triage_indicator(value, cfg=cfg)
    rd = res.to_dict()
    if extra_meta.get("file_path"):
        rd.setdefault("metadata", {})["file_path"] = extra_meta["file_path"]
    return _apply_wazuh_context(rd, parsed, scoring_mode=cfg.scoring_mode)


def _format_timeline_entry(parsed: Dict[str, Any]) -> Tuple[str, str]:
    title = f"Wazuh Rule {parsed['rule_id'] or '?'} (lvl {parsed['rule_level']}): {parsed['rule_description'][:100]}"
    bits: List[str] = []
    if parsed.get("agent_name"):
        host_str = parsed["agent_name"] + (f" ({parsed['agent_ip']})" if parsed.get("agent_ip") else "")
        bits.append(f"Host: {host_str}")
    if parsed.get("srcuser") or parsed.get("dstuser") or parsed.get("username"):
        if parsed.get("srcuser") and parsed.get("dstuser") and parsed["srcuser"] != parsed["dstuser"]:
            bits.append(f"User: {parsed['srcuser']} → {parsed['dstuser']}")
        else:
            bits.append(f"User: {parsed.get('username') or parsed.get('srcuser') or parsed.get('dstuser')}")
    if parsed.get("command_line"):
        bits.append(f"Cmd: {parsed['command_line'][:160]}")
    elif parsed.get("syscheck_path"):
        bits.append(f"File: {parsed['syscheck_path']}")
    elif parsed.get("rootcheck_title"):
        bits.append(f"Finding: {parsed['rootcheck_title'][:140]}")
    elif parsed.get("image"):
        bits.append(f"Image: {parsed['image']}")
    if parsed.get("srcip") or parsed.get("dstip"):
        net_s = f"{parsed.get('srcip') or '?'} → {parsed.get('dstip') or '?'}"
        bits.append(f"Net: {net_s}")
    if parsed.get("sha256"):
        bits.append(f"SHA256: {parsed['sha256'][:16]}…")
    if parsed.get("full_log") and not parsed.get("command_line"):
        bits.append(f"Log: {parsed['full_log'][:180]}")
    return title, " | ".join(bits)


def ingest_wazuh_alert(
    alert: Dict[str, Any],
    cfg: RuntimeConfig,
    store: HistoryStore,
    *,
    case_id: Optional[int] = None,
    auto_case: bool = True,
) -> Dict[str, Any]:
    """Parse, normalize, deduplicate, and ingest a Wazuh JSON alert into a Case.

    - Drops rules listed in ``WAZUH_IGNORED_RULES`` cleanly at ingest.
    - Matches open Cases by correlation key ``(agent_id, primary_mitre_id)`` when MITRE is present,
      or ``(agent_id, rule_id)`` otherwise, so unrelated incidents on the same host open separate Cases.
    - Deduplicates identical alerts in open Cases via normalized SHA-256 fingerprint (excluding
      timestamp, alert_id, and bracketed PIDs) and increments ``occurrences``.
    - Preserves the original Wazuh JSON payload as attached raw evidence on the Case.
    - Routes ONLY extracted observables (commands, files/hashes, network IOCs) into TriageTool's
      scoring pipeline — never generating fake `.txt` script artifacts for alert wrappers.
    """
    parsed = parse_wazuh_alert(alert)
    rule_id = parsed["rule_id"]

    # 1. Optional ignore/noise list (e.g. WAZUH_IGNORED_RULES=510,516)
    if rule_id and rule_id in ignored_wazuh_rules(cfg):
        return {
            "ok": True,
            "ignored": True,
            "deduplicated": False,
            "occurrences": 0,
            "reason": f"Rule {rule_id} is suppressed by WAZUH_IGNORED_RULES.",
            "rule_id": rule_id,
            "history_id": None,
            "history_ids": [],
            "artifacts_created": 0,
            "case_id": None,
            "event_id": None,
            "wazuh_alert": parsed,
            "result": None,
        }

    correlation_key = compute_case_correlation_key(parsed)
    fingerprint = compute_alert_fingerprint(parsed)
    observables = extract_wazuh_observables(parsed)
    tl_title, tl_details = _format_timeline_entry(parsed)

    client = cfg.client_profile if isinstance(cfg.client_profile, dict) else None
    cid = int(client["id"]) if client and client.get("id") else None
    cname = str(client.get("name", "")) if client else ""

    should_case = bool(case_id) or bool(auto_case)

    # 2. Fast-path deduplication check under lock before triaging observables
    with _WAZUH_CASE_LOCK:
        target_cid: Optional[int] = case_id
        if should_case and not target_cid:
            target_cid = store.find_open_case_by_correlation_key(correlation_key, client_id=cid)

        if target_cid and store.find_case_event_by_fingerprint(target_cid, fingerprint):
            ev, dedup = store.upsert_case_event(
                target_cid,
                fingerprint=fingerprint,
                parsed=parsed,
                raw_alert=alert,
                source="wazuh",
                timeline_title=tl_title,
                timeline_details=tl_details,
            )
            existing_case = store.get_case(target_cid)
            primary_hid: Optional[int] = None
            primary_rd: Optional[Dict[str, Any]] = None
            if existing_case and existing_case.get("scans"):
                first_sc = existing_case["scans"][0]
                primary_hid = first_sc.get("history_id")
                primary_rd = first_sc.get("report")
            return {
                "ok": True,
                "ignored": False,
                "deduplicated": dedup,
                "occurrences": int((ev or {}).get("occurrences") or 1),
                "history_id": primary_hid,
                "history_ids": [],
                "artifacts_created": 0,
                "case_id": target_cid,
                "event_id": (ev or {}).get("id"),
                "correlation_key": correlation_key,
                "fingerprint": fingerprint,
                "wazuh_alert": parsed,
                "result": primary_rd,
            }

        # Collect existing artifact_ids already linked to this Case so we never duplicate scored artifacts
        existing_artifact_ids: set[str] = set()
        if target_cid:
            existing_case = store.get_case(target_cid)
            if existing_case:
                existing_artifact_ids = {str(s.get("artifact_id") or "") for s in (existing_case.get("scans") or [])}

        # 3. Triage ONLY extracted actionable observables (never score the JSON/log wrapper)
        scored_results: List[Dict[str, Any]] = []
        created_hids: List[int] = []
        for kind, val, extra_meta in observables:
            rd = _triage_observable(kind, val, extra_meta, parsed, cfg)
            aid = str(rd.get("artifact_id") or "")
            if aid and aid in existing_artifact_ids:
                # Observable already scored and linked in this Case
                if not scored_results:
                    scored_results.append(rd)
                continue
            existing_artifact_ids.add(aid)
            hid = store.record_scan(rd, mode="wazuh", scoring_mode=cfg.scoring_mode, client_id=cid, client_name=cname)
            if hid is not None:
                created_hids.append(hid)
            scored_results.append(rd)

        primary_rd = scored_results[0] if scored_results else None
        primary_hid = created_hids[0] if created_hids else None
        max_risk = max((float(r.get("risk_score", 0.0)) for r in scored_results), default=0.0)

        # 4. Create or update Case + store structured telemetry event & raw JSON evidence + Blast Radius
        linked_case: Optional[Dict[str, Any]] = None
        event_rec: Optional[Dict[str, Any]] = None
        if should_case:
            if target_cid:
                for hid in created_hids:
                    store.add_scan_to_case(target_cid, hid)
                linked_case = store.get_case(target_cid)
            else:
                sev = (
                    "CRITICAL" if (parsed["rule_level"] >= 12 or max_risk >= 9.0)
                    else ("HIGH" if (parsed["rule_level"] >= 10 or max_risk >= 7.0)
                    else ("MEDIUM" if (parsed["rule_level"] >= 7 or max_risk >= 5.0) else "LOW"))
                )
                linked_case = store.create_case(
                    f"Wazuh: {parsed['agent_name']} — {parsed['rule_description'][:70]}",
                    client_id=cid,
                    client_name=cname,
                    severity=sev,
                    notes=f"Auto-created from Wazuh Rule {parsed['rule_id']} (level {parsed['rule_level']}).",
                    history_ids=created_hids,
                    template="malware_endpoint",
                    correlation_key=correlation_key,
                )

            if linked_case:
                lcid = int(linked_case["id"])
                existing_assets = {
                    (a["asset_type"].lower(), a["identifier"].lower())
                    for a in (linked_case.get("assets") or [])
                }
                if parsed["agent_name"] and ("host", parsed["agent_name"].lower()) not in existing_assets:
                    store.add_case_asset(
                        lcid,
                        parsed["agent_name"],
                        asset_type="host",
                        criticality="high" if parsed["rule_level"] >= 10 else "standard",
                        notes=f"Wazuh agent #{parsed['agent_id'] or '?'} ({parsed['agent_ip'] or 'no IP'}) — Rule {parsed['rule_id']}",
                    )
                    existing_assets.add(("host", parsed["agent_name"].lower()))

                for u in parsed.get("users") or []:
                    if ("user", u.lower()) not in existing_assets:
                        is_admin = any(k in u.lower() for k in ("admin", "system", "root"))
                        role_note = []
                        if u == parsed.get("srcuser"):
                            role_note.append("srcuser")
                        if u == parsed.get("dstuser"):
                            role_note.append("dstuser")
                        role_sfx = f" ({'/'.join(role_note)})" if role_note else ""
                        store.add_case_asset(
                            lcid,
                            u,
                            asset_type="user",
                            privilege="admin" if is_admin else "standard",
                            notes=f"Observed on {parsed['agent_name']}{role_sfx} — Rule {parsed['rule_id']}",
                        )
                        existing_assets.add(("user", u.lower()))

                for ip in (parsed.get("internal_ips") or [])[:4]:
                    if ip != parsed.get("agent_ip") and ("ip", ip.lower()) not in existing_assets:
                        store.add_case_asset(
                            lcid,
                            ip,
                            asset_type="ip",
                            notes=f"Internal IP observed in Wazuh Rule {parsed['rule_id']} on {parsed['agent_name']}",
                        )
                        existing_assets.add(("ip", ip.lower()))

                event_rec, _ = store.upsert_case_event(
                    lcid,
                    fingerprint=fingerprint,
                    parsed=parsed,
                    raw_alert=alert,
                    source="wazuh",
                    timeline_title=tl_title,
                    timeline_details=tl_details,
                )

    return {
        "ok": True,
        "ignored": False,
        "deduplicated": False,
        "occurrences": int((event_rec or {}).get("occurrences") or 1),
        "history_id": primary_hid,
        "history_ids": created_hids,
        "artifacts_created": len(created_hids),
        "case_id": linked_case["id"] if linked_case else None,
        "event_id": (event_rec or {}).get("id"),
        "correlation_key": correlation_key,
        "fingerprint": fingerprint,
        "wazuh_alert": parsed,
        "result": primary_rd,
    }
