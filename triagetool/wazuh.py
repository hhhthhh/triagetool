"""Wazuh SIEM / Sysmon alert ingestion -> auto-triage, Incident Case creation, and Blast Radius population."""

from __future__ import annotations

import ipaddress
import re
import threading
from typing import Any, Dict, List, Optional

from .config import RuntimeConfig, category_weight
from .models.signals import Signal
from .pipeline import triage_bytes, triage_indicator
from .scoring.engine import (
    apply_guardrails,
    compute_confidence,
    compute_risk_score,
    confidence_label,
    recommended_action,
    verdict_from_score,
)
from .storage import HistoryStore

_SHA256_RE = re.compile(r"\b([a-fA-F0-9]{64})\b")
_MD5_LABELED_RE = re.compile(r"(?i)\bMD5=([a-f0-9]{32})\b")
_MD5_RE = re.compile(r"\b([a-fA-F0-9]{32})\b")
_URL_RE = re.compile(r"https?://[^\s'\"<>]{4,220}", re.IGNORECASE)
_WAZUH_CASE_LOCK = threading.Lock()


_LAN_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("fc00::/7"),
)


def _is_external_ip(val: str) -> bool:
    try:
        ip = ipaddress.ip_address(val.strip())
    except ValueError:
        return False
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return False
    return not any(ip in net for net in _LAN_NETS)


def parse_wazuh_alert(alert: Dict[str, Any]) -> Dict[str, Any]:
    """Extract normalized agent, rule, Sysmon/FIM telemetry, and IOCs from a Wazuh JSON alert."""
    agent = alert.get("agent") if isinstance(alert.get("agent"), dict) else {}
    rule = alert.get("rule") if isinstance(alert.get("rule"), dict) else {}
    data = alert.get("data") if isinstance(alert.get("data"), dict) else {}
    syscheck = alert.get("syscheck") if isinstance(alert.get("syscheck"), dict) else {}

    win = data.get("win") if isinstance(data.get("win"), dict) else {}
    evdata = win.get("eventdata") if isinstance(win.get("eventdata"), dict) else {}
    winsys = win.get("system") if isinstance(win.get("system"), dict) else {}

    agent_id = str(agent.get("id") or "")
    agent_name = str(agent.get("name") or "unknown-agent").strip()
    agent_ip = str(agent.get("ip") or "").strip()

    rule_id = str(rule.get("id") or "")
    try:
        rule_level = int(rule.get("level") or 0)
    except (TypeError, ValueError):
        rule_level = 0
    rule_desc = str(rule.get("description") or "Wazuh Alert").strip()
    rule_groups = [str(g) for g in (rule.get("groups") or [])]
    mitre_raw = rule.get("mitre") if isinstance(rule.get("mitre"), dict) else {}
    mitre_ids = [str(m) for m in (mitre_raw.get("id") or [])]

    event_id = str(winsys.get("eventID") or "")
    username = str(
        evdata.get("user")
        or evdata.get("targetUserName")
        or data.get("dstuser")
        or data.get("srcuser")
        or ""
    ).strip()
    image = str(evdata.get("image") or evdata.get("targetFilename") or syscheck.get("path") or "").strip()
    command_line = str(evdata.get("commandLine") or "").strip()
    parent_image = str(evdata.get("parentImage") or "").strip()
    target_object = str(evdata.get("targetObject") or "").strip()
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

    # Extract network indicators (Sysmon Event 3/22 + generic data fields)
    raw_ips = [
        str(x).strip()
        for x in (evdata.get("destinationIp"), data.get("dstip"), data.get("srcip"))
        if x and str(x).strip()
    ]
    external_ips = sorted({ip for ip in raw_ips if _is_external_ip(ip)})
    internal_ips = sorted({ip for ip in raw_ips if not _is_external_ip(ip) and ip not in {"127.0.0.1", "::1", "0.0.0.0"}})

    domains = sorted({
        str(x).strip().rstrip(".").lower()
        for x in (evdata.get("queryName"), evdata.get("destinationHostname"))
        if x and "." in str(x) and not str(x).strip().lower().endswith((".local", ".arpa"))
    })
    urls = sorted(set(_URL_RE.findall(f"{command_line}\n{full_log}")))[:10]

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
        "mitre_ids": mitre_ids,
        "sysmon_event_id": event_id,
        "username": username,
        "image": image,
        "command_line": command_line,
        "parent_image": parent_image,
        "target_object": target_object,
        "sha256": sha256,
        "md5": md5,
        "external_ips": external_ips,
        "internal_ips": internal_ips,
        "domains": domains,
        "urls": urls,
        "full_log": full_log[:1200],
    }


def _apply_wazuh_context(result_dict: Dict[str, Any], parsed: Dict[str, Any], *, scoring_mode: str) -> Dict[str, Any]:
    """Attach Wazuh alert metadata + deterministic Wazuh rule signal and re-score."""
    meta = result_dict.setdefault("metadata", {})
    meta["wazuh_alert"] = parsed
    iocs = meta.setdefault("iocs", {})
    if parsed["sha256"]:
        iocs["sha256"] = sorted(set(iocs.get("sha256") or []) | {parsed["sha256"]})
    if parsed["md5"]:
        iocs["md5"] = sorted(set(iocs.get("md5") or []) | {parsed["md5"]})
    if parsed["domains"]:
        iocs["domains"] = sorted(set(iocs.get("domains") or []) | set(parsed["domains"]))[:25]
    if parsed["external_ips"]:
        iocs["ips"] = sorted(set(iocs.get("ips") or []) | set(parsed["external_ips"]))[:25]
    if parsed["urls"]:
        iocs["urls"] = sorted(set(iocs.get("urls") or []) | set(parsed["urls"]))[:25]

    lvl = int(parsed.get("rule_level") or 0)
    if lvl >= 7:
        sev = 0.80 if lvl >= 12 else (0.68 if lvl >= 10 else 0.52)
        atype = str(result_dict.get("artifact_type") or "unknown")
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
        existing.append(
            Signal(
                signal_id=f"wazuh:{parsed['rule_id'] or 'alert'}",
                category="behavioral",
                source="wazuh_siem",
                title=f"Wazuh Rule {parsed['rule_id']} (Level {lvl}): {parsed['rule_description'][:90]}",
                description=f"Agent {parsed['agent_name']} ({parsed['agent_ip'] or 'n/a'})"
                + (f" • User: {parsed['username']}" if parsed["username"] else "")
                + (f" • Image: {parsed['image']}" if parsed["image"] else ""),
                severity=sev,
                weight=category_weight(atype, "behavioral"),
                reliability=0.84,
                direction="malicious",
                evidence_ref=f"wazuh:rule:{parsed['rule_id']}",
                metadata={"wazuh_rule_level": lvl, "mitre_ids": parsed["mitre_ids"]},
            )
        )
        att = list(result_dict.get("analyzers_attempted") or [])
        succ = list(result_dict.get("analyzers_succeeded") or [])
        if "wazuh_siem" not in att:
            att.append("wazuh_siem")
        if "wazuh_siem" not in succ:
            succ.append("wazuh_siem")
        raw_risk = compute_risk_score(existing, scoring_mode=scoring_mode)
        final_risk, guardrails = apply_guardrails(existing, raw_risk, scoring_mode=scoring_mode)
        conf, cov, agr, mean_rel = compute_confidence(existing, att, succ)
        result_dict["signals"] = [s.to_dict() for s in existing]
        result_dict["analyzers_attempted"] = att
        result_dict["analyzers_succeeded"] = succ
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


def ingest_wazuh_alert(
    alert: Dict[str, Any],
    cfg: RuntimeConfig,
    store: HistoryStore,
    *,
    case_id: Optional[int] = None,
    auto_case: bool = True,
) -> Dict[str, Any]:
    """Triage a Wazuh JSON alert, save to history, and optionally create/update an IR Case + Blast Radius."""
    parsed = parse_wazuh_alert(alert)

    # Choose the richest artifact/indicator to triage
    if parsed["command_line"] and len(parsed["command_line"]) >= 12:
        fname = f"wazuh_{parsed['agent_name']}_rule{parsed['rule_id'] or '0'}.ps1"
        res = triage_bytes(parsed["command_line"].encode("utf-8", errors="replace"), filename=fname, cfg=cfg)
    elif parsed["sha256"]:
        res = triage_indicator(parsed["sha256"], cfg=cfg)
    elif parsed["urls"]:
        res = triage_indicator(parsed["urls"][0], cfg=cfg)
    elif parsed["domains"]:
        res = triage_indicator(parsed["domains"][0], cfg=cfg)
    elif parsed["external_ips"]:
        res = triage_indicator(parsed["external_ips"][0], cfg=cfg)
    else:
        blob = "\n".join(
            x for x in (parsed["rule_description"], parsed["image"], parsed["target_object"], parsed["full_log"]) if x
        ) or "wazuh_alert"
        fname = f"wazuh_{parsed['agent_name']}_rule{parsed['rule_id'] or '0'}.txt"
        res = triage_bytes(blob.encode("utf-8", errors="replace"), filename=fname, cfg=cfg)

    rd = _apply_wazuh_context(res.to_dict(), parsed, scoring_mode=cfg.scoring_mode)

    client = cfg.client_profile if isinstance(cfg.client_profile, dict) else None
    cid = int(client["id"]) if client and client.get("id") else None
    cname = str(client.get("name", "")) if client else ""
    hid = store.record_scan(rd, mode="wazuh", scoring_mode=cfg.scoring_mode, client_id=cid, client_name=cname)

    linked_case: Optional[Dict[str, Any]] = None
    should_case = bool(case_id) or (auto_case and (parsed["rule_level"] >= 7 or float(rd.get("risk_score", 0.0)) >= 6.0))
    if should_case:
        agent_prefix = f"wazuh: {parsed['agent_name'].lower()} "
        with _WAZUH_CASE_LOCK:
            target_cid = case_id
            if not target_cid:
                # Reuse an existing OPEN/INVESTIGATING case for this exact agent name
                for existing_c in store.list_cases(client_id=cid):
                    if existing_c.get("status") in {"OPEN", "INVESTIGATING"} and str(existing_c.get("title", "")).lower().startswith(agent_prefix):
                        target_cid = int(existing_c["id"])
                        break
            if target_cid:
                if hid:
                    store.add_scan_to_case(target_cid, hid)
                linked_case = store.get_case(target_cid)
            else:
                sev = "CRITICAL" if parsed["rule_level"] >= 12 or float(rd.get("risk_score", 0.0)) >= 9.0 else (
                    "HIGH" if parsed["rule_level"] >= 10 or float(rd.get("risk_score", 0.0)) >= 7.0 else "MEDIUM"
                )
                linked_case = store.create_case(
                    f"Wazuh: {parsed['agent_name']} — {parsed['rule_description'][:70]}",
                    client_id=cid,
                    client_name=cname,
                    severity=sev,
                    notes=f"Auto-created from Wazuh Rule {parsed['rule_id']} (level {parsed['rule_level']}).",
                    history_ids=[hid] if hid else [],
                    template="malware_endpoint",
                )

            if linked_case:
                lcid = int(linked_case["id"])
                existing_assets = {(a["asset_type"].lower(), a["identifier"].lower()) for a in (linked_case.get("assets") or [])}
                if parsed["agent_name"] and ("host", parsed["agent_name"].lower()) not in existing_assets:
                    store.add_case_asset(
                        lcid,
                        parsed["agent_name"],
                        asset_type="host",
                        criticality="high" if parsed["rule_level"] >= 10 else "standard",
                        notes=f"Wazuh agent #{parsed['agent_id']} ({parsed['agent_ip'] or 'no IP'}) — Rule {parsed['rule_id']}",
                    )
                if parsed["username"] and ("user", parsed["username"].lower()) not in existing_assets:
                    is_admin = any(k in parsed["username"].lower() for k in ("admin", "system", "root"))
                    store.add_case_asset(
                        lcid,
                        parsed["username"],
                        asset_type="user",
                        privilege="admin" if is_admin else "standard",
                        notes=f"Observed on {parsed['agent_name']} (Sysmon/Windows)",
                    )
                detail_bits = [x for x in (parsed["image"], parsed["command_line"][:160], parsed["sha256"][:16]) if x]
                linked_case = store.add_case_timeline_event(
                    lcid,
                    f"Wazuh Rule {parsed['rule_id']} (lvl {parsed['rule_level']}): {parsed['rule_description'][:100]}",
                    phase="detection",
                    details=" | ".join(detail_bits),
                    event_time=parsed["timestamp"] or None,
                    actor="wazuh",
                )

    return {
        "ok": True,
        "history_id": hid,
        "case_id": linked_case["id"] if linked_case else None,
        "wazuh_alert": parsed,
        "result": rd,
    }
