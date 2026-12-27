"""Free/free-tier threat-intel connectors with local SQLite TTL cache.

Supported sources (all opt-in via `--online` or GUI toggle):
  - RDAP (free, no key needed): domain registration age
  - MalwareBazaar (abuse.ch, free): hash lookup
  - URLhaus (abuse.ch, free): URL lookup
  - VirusTotal (free tier, VT_API_KEY): hash / URL / domain / IP lookup
  - AbuseIPDB (free tier, ABUSEIPDB_API_KEY): IP reputation lookup
"""

from __future__ import annotations

import base64
import json
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from ..config import RuntimeConfig, category_weight, source_reliability
from ..models.signals import ArtifactBundle, Signal


class LookupCache:
    """Thread-safe SQLite WAL TTL cache to respect free API rate limits."""

    def __init__(self, path: Path, ttl_seconds: int = 86400) -> None:
        self.path = path
        self.ttl = ttl_seconds
        self._lock = threading.Lock()
        self._enabled = True
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self._connect() as conn:
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS ti_cache (key TEXT PRIMARY KEY, value TEXT, ts INTEGER)"
                )
                # Periodically prune expired entries
                conn.execute("DELETE FROM ti_cache WHERE ts < ?", (int(time.time()) - self.ttl * 2,))
        except (OSError, sqlite3.Error):
            self._enabled = False

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=5.0)
        conn.execute("PRAGMA busy_timeout=5000")
        return conn

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        if not self._enabled:
            return None
        try:
            with self._lock, self._connect() as conn:
                row = conn.execute("SELECT value, ts FROM ti_cache WHERE key = ?", (key,)).fetchone()
            if not row:
                return None
            val, ts = row
            if int(time.time()) - int(ts) > self.ttl:
                return None
            return json.loads(val)
        except (sqlite3.Error, json.JSONDecodeError, ValueError):
            return None

    def set(self, key: str, value: Dict[str, Any]) -> None:
        if not self._enabled:
            return
        try:
            with self._lock, self._connect() as conn:
                conn.execute(
                    "INSERT OR REPLACE INTO ti_cache (key, value, ts) VALUES (?, ?, ?)",
                    (key, json.dumps(value), int(time.time())),
                )
        except sqlite3.Error:
            pass


def _http_json(
    url: str,
    *,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    body: Optional[bytes] = None,
    timeout: int = 12,
) -> Dict[str, Any]:
    hdrs = {"User-Agent": "triagetool/0.1"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def run_threat_intel(bundle: ArtifactBundle, cfg: RuntimeConfig, indicator: str, cache: Optional[LookupCache] = None) -> None:
    """Run applicable free threat-intel lookups concurrently for a hash, URL, domain, or IP."""
    if not cfg.online:
        return
    if cache is None:
        cache = LookupCache(cfg.cache_path, cfg.cache_ttl_seconds)

    atype = bundle.artifact_type
    sha256 = bundle.metadata.get("sha256") or (indicator if atype == "hash" and len(indicator) == 64 else None)
    tasks: List[Callable[[], None]] = []

    if sha256:
        tasks.append(lambda: _lookup_malwarebazaar(bundle, sha256, cfg, cache))
        tasks.append(lambda: _lookup_threatfox(bundle, sha256, cfg, cache))
        if cfg.vt_api_key:
            tasks.append(lambda: _lookup_virustotal(bundle, f"files/{sha256}", f"vt:file:{sha256}", cfg, cache))
        if cfg.otx_api_key:
            tasks.append(lambda: _lookup_otx(bundle, f"file/{sha256}/general", f"otx:file:{sha256}", cfg, cache))
        if cfg.misp_url and cfg.misp_api_key:
            from ..misp import lookup_misp
            tasks.append(lambda: lookup_misp(bundle, sha256, cfg))

    if atype == "url":
        tasks.append(lambda: _lookup_urlhaus(bundle, indicator, cfg, cache))
        tasks.append(lambda: _lookup_threatfox(bundle, indicator, cfg, cache))
        if cfg.vt_api_key:
            url_id = base64.urlsafe_b64encode(indicator.encode("utf-8")).decode("ascii").rstrip("=")
            tasks.append(lambda uid=url_id: _lookup_virustotal(bundle, f"urls/{uid}", f"vt:url:{indicator}", cfg, cache))
        host = urllib.parse.urlparse(indicator).hostname
        if host:
            tasks.append(lambda h=host: _lookup_rdap_domain(bundle, h, cfg, cache))
            if cfg.urlscan_api_key:
                tasks.append(lambda h=host, u=indicator: _lookup_urlscan(bundle, h, cfg, cache, url=u))
        if cfg.misp_url and cfg.misp_api_key:
            from ..misp import lookup_misp
            tasks.append(lambda: lookup_misp(bundle, indicator, cfg))

    elif atype == "domain":
        tasks.append(lambda: _lookup_rdap_domain(bundle, indicator, cfg, cache))
        tasks.append(lambda: _lookup_threatfox(bundle, indicator, cfg, cache))
        if cfg.vt_api_key:
            tasks.append(lambda: _lookup_virustotal(bundle, f"domains/{indicator}", f"vt:dom:{indicator}", cfg, cache))
        if cfg.otx_api_key:
            tasks.append(lambda: _lookup_otx(bundle, f"domain/{indicator}/general", f"otx:dom:{indicator}", cfg, cache))
        if cfg.urlscan_api_key:
            tasks.append(lambda: _lookup_urlscan(bundle, indicator, cfg, cache))
        if cfg.misp_url and cfg.misp_api_key:
            from ..misp import lookup_misp
            tasks.append(lambda: lookup_misp(bundle, indicator, cfg))

    elif atype == "ip":
        tasks.append(lambda: _lookup_threatfox(bundle, indicator, cfg, cache))
        if cfg.abuseipdb_api_key:
            tasks.append(lambda: _lookup_abuseipdb(bundle, indicator, cfg, cache))
        if cfg.vt_api_key:
            tasks.append(lambda: _lookup_virustotal(bundle, f"ip_addresses/{indicator}", f"vt:ip:{indicator}", cfg, cache))
        if cfg.otx_api_key:
            tasks.append(lambda: _lookup_otx(bundle, f"IPv4/{indicator}/general", f"otx:ip:{indicator}", cfg, cache))
        if cfg.misp_url and cfg.misp_api_key:
            from ..misp import lookup_misp
            tasks.append(lambda: lookup_misp(bundle, indicator, cfg))

    if len(tasks) <= 1:
        for fn in tasks:
            fn()
    else:
        # Pre-initialize shared intel_summary dict before fanning out threads
        with bundle._lock:
            bundle.metadata.setdefault("intel_summary", {})
        with ThreadPoolExecutor(max_workers=min(6, len(tasks))) as pool:
            futs = [pool.submit(fn) for fn in tasks]
            for f in futs:
                f.result()


def _lookup_malwarebazaar(bundle: ArtifactBundle, sha256: str, cfg: RuntimeConfig, cache: LookupCache) -> None:
    ckey = f"mb:{sha256}"
    try:
        data = cache.get(ckey)
        if data is None:
            headers = {"Content-Type": "application/x-www-form-urlencoded"}
            if cfg.abusech_auth_key:
                headers["Auth-Key"] = cfg.abusech_auth_key
            body = urllib.parse.urlencode({"query": "get_info", "hash": sha256}).encode("utf-8")
            data = _http_json("https://mb-api.abuse.ch/api/v1/", method="POST", headers=headers, body=body, timeout=cfg.http_timeout)
            cache.set(ckey, data)
        status = data.get("query_status")
        if status == "ok" and data.get("data"):
            sample = data["data"][0]
            sig_name = sample.get("signature") or "Unknown malware"
            tags = [str(t) for t in (sample.get("tags") or [])][:8]
            intel = bundle.metadata.setdefault("intel_summary", {})
            intel["malwarebazaar"] = {
                "signature": sig_name,
                "delivery_method": sample.get("delivery_method"),
                "file_type": sample.get("file_type"),
                "imphash": sample.get("imphash"),
                "tlsh": sample.get("tlsh"),
                "tags": tags,
                "first_seen": sample.get("first_seen"),
                "yara_rules": [r.get("rule_name") for r in (sample.get("yara_rules") or []) if isinstance(r, dict) and r.get("rule_name")][:6],
            }
            bundle.add_signal(
                Signal(
                    signal_id=f"{bundle.artifact_id[:12]}:mb_hit",
                    category="reputation",
                    source="malwarebazaar",
                    title=f"MalwareBazaar Match: {sig_name}",
                    description=f"Hash found in abuse.ch MalwareBazaar (tags: {', '.join(tags)}).",
                    severity=0.95,
                    weight=category_weight(bundle.artifact_type, "reputation"),
                    reliability=source_reliability("malwarebazaar"),
                    direction="malicious",
                    evidence_ref=f"malwarebazaar:{sha256[:16]}",
                    metadata={"engine_hits": 3, "signature": sig_name},
                )
            )
            bundle.mark_succeeded("malwarebazaar")
        elif status == "hash_not_found":
            bundle.mark_no_data("malwarebazaar")
        else:
            bundle.mark_failed("malwarebazaar", str(status))
    except Exception as exc:
        bundle.mark_failed("malwarebazaar", str(exc))


def _lookup_urlhaus(bundle: ArtifactBundle, url: str, cfg: RuntimeConfig, cache: LookupCache) -> None:
    ckey = f"uh:{url}"
    try:
        data = cache.get(ckey)
        if data is None:
            headers = {"Content-Type": "application/x-www-form-urlencoded"}
            if cfg.abusech_auth_key:
                headers["Auth-Key"] = cfg.abusech_auth_key
            body = urllib.parse.urlencode({"url": url}).encode("utf-8")
            data = _http_json("https://urlhaus-api.abuse.ch/v1/url/", method="POST", headers=headers, body=body, timeout=cfg.http_timeout)
            cache.set(ckey, data)
        status = data.get("query_status")
        if status == "ok":
            threat = data.get("threat") or "malware_download"
            bundle.add_signal(
                Signal(
                    signal_id=f"{bundle.artifact_id[:12]}:urlhaus_hit",
                    category="reputation",
                    source="urlhaus",
                    title=f"URLhaus Listed Malicious URL ({threat})",
                    description=f"URL status: {data.get('url_status', 'unknown')}.",
                    severity=0.93,
                    weight=category_weight(bundle.artifact_type, "reputation"),
                    reliability=source_reliability("urlhaus"),
                    direction="malicious",
                    evidence_ref="urlhaus",
                    metadata={"engine_hits": 3, "threat": threat},
                )
            )
            bundle.mark_succeeded("urlhaus")
        elif status == "no_results":
            bundle.mark_no_data("urlhaus")
        else:
            bundle.mark_failed("urlhaus", str(status))
    except Exception as exc:
        bundle.mark_failed("urlhaus", str(exc))


def _lookup_virustotal(bundle: ArtifactBundle, endpoint: str, ckey: str, cfg: RuntimeConfig, cache: LookupCache) -> None:
    try:
        data = cache.get(ckey)
        if data is None:
            headers = {"x-apikey": cfg.vt_api_key or ""}
            data = _http_json(f"https://www.virustotal.com/api/v3/{endpoint}", headers=headers, timeout=cfg.http_timeout)
            cache.set(ckey, data)
        attrs = data.get("data", {}).get("attributes", {}) or {}
        stats = attrs.get("last_analysis_stats") or {}
        mal = int(stats.get("malicious", 0))
        susp = int(stats.get("suspicious", 0))
        total = max(1, sum(int(v) for v in stats.values()))

        # Extract compact rich VirusTotal metadata (signature, family, crowdsourced YARA/IDS, submissions)
        sig_info = attrs.get("signature_info") or {}
        sig_verified = str(sig_info.get("verified") or "").lower()
        signers = sig_info.get("signers") or sig_info.get("product") or ""
        threat_cls = attrs.get("popular_threat_classification") or {}
        threat_label = threat_cls.get("suggested_threat_label") or ""
        yara_hits = [r.get("rule_name") for r in (attrs.get("crowdsourced_yara_results") or []) if isinstance(r, dict) and r.get("rule_name")][:6]
        ids_hits = [r.get("rule_msg") for r in (attrs.get("crowdsourced_ids_results") or []) if isinstance(r, dict) and r.get("rule_msg")][:5]
        sb_verdicts = {
            k: (v.get("category") if isinstance(v, dict) else str(v))
            for k, v in (attrs.get("sandbox_verdicts") or {}).items()
        }

        intel = bundle.metadata.setdefault("intel_summary", {})
        intel["virustotal"] = {
            "malicious": mal,
            "suspicious": susp,
            "total": total,
            "threat_label": threat_label,
            "signed_verified": sig_verified == "signed",
            "signers": str(signers)[:140] if signers else "",
            "times_submitted": attrs.get("times_submitted"),
            "meaningful_name": attrs.get("meaningful_name"),
            "type_description": attrs.get("type_description"),
            "yara_hits": yara_hits,
            "ids_hits": ids_hits,
            "sandbox_verdicts": sb_verdicts,
        }

        # Verified Authenticode signature from VT feeds the deterministic guardrail
        if sig_verified == "signed":
            bundle.add_signal(
                Signal(
                    signal_id=f"{bundle.artifact_id[:12]}:vt_signed_valid",
                    category="authentication",
                    source="authenticode_valid",
                    title=f"Valid Authenticode Signature ({str(signers)[:60] or 'Verified'})",
                    description="VirusTotal verified the digital signature chain.",
                    severity=0.75,
                    weight=category_weight(bundle.artifact_type, "authentication"),
                    reliability=source_reliability("authenticode_valid"),
                    direction="benign",
                    evidence_ref="virustotal:signature_info",
                )
            )

        if yara_hits:
            bundle.add_signal(
                Signal(
                    signal_id=f"{bundle.artifact_id[:12]}:vt_crowdsourced_yara",
                    category="static_analysis",
                    source="virustotal",
                    title=f"VT Crowdsourced YARA ({len(yara_hits)} rule(s))",
                    description=f"Matched: {', '.join(yara_hits[:4])}.",
                    severity=min(0.90, 0.65 + 0.06 * len(yara_hits)),
                    weight=category_weight(bundle.artifact_type, "static_analysis"),
                    reliability=0.86,
                    direction="malicious",
                    evidence_ref="virustotal:crowdsourced_yara",
                )
            )

        if mal >= 1 or susp >= 2:
            sev = min(1.0, 0.45 + (mal + 0.5 * susp) / max(8.0, total * 0.25))
            bundle.add_signal(
                Signal(
                    signal_id=f"{bundle.artifact_id[:12]}:vt_mal",
                    category="reputation",
                    source="virustotal",
                    title=f"VirusTotal Detections: {mal}/{total} malicious" + (f" ({threat_label})" if threat_label else ""),
                    description=f"Malicious: {mal}, Suspicious: {susp}, Total engines: {total}.",
                    severity=sev,
                    weight=category_weight(bundle.artifact_type, "reputation"),
                    reliability=source_reliability("virustotal"),
                    direction="malicious",
                    evidence_ref=f"virustotal:{endpoint}",
                    metadata={"engine_hits": mal, "suspicious": susp, "total": total, "threat_label": threat_label},
                )
            )
        else:
            bundle.add_signal(
                Signal(
                    signal_id=f"{bundle.artifact_id[:12]}:vt_clean",
                    category="reputation",
                    source="virustotal",
                    title=f"VirusTotal Clean: 0/{total} malicious",
                    description="No VirusTotal engines flagged this artifact as malicious.",
                    severity=0.70,
                    weight=category_weight(bundle.artifact_type, "reputation"),
                    reliability=source_reliability("virustotal"),
                    direction="benign",
                    evidence_ref=f"virustotal:{endpoint}",
                )
            )

        # Passively pull VT cloud sandbox behaviour_summary for files (zero upload!)
        if endpoint.startswith("files/"):
            _lookup_vt_behaviour(bundle, endpoint.split("/", 1)[1], cfg, cache)

        bundle.mark_succeeded("virustotal")
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            bundle.mark_no_data("virustotal")
        else:
            bundle.mark_failed("virustotal", f"HTTP {exc.code}")
    except Exception as exc:
        bundle.mark_failed("virustotal", str(exc))


def _lookup_vt_behaviour(bundle: ArtifactBundle, sha256: str, cfg: RuntimeConfig, cache: LookupCache) -> None:
    """Passive pull of VirusTotal cloud sandbox behaviour_summary by hash (never uploads)."""
    ckey = f"vt:beh:{sha256}"
    try:
        data = cache.get(ckey)
        if data is None:
            headers = {"x-apikey": cfg.vt_api_key or ""}
            data = _http_json(
                f"https://www.virustotal.com/api/v3/files/{sha256}/behaviour_summary",
                headers=headers,
                timeout=cfg.http_timeout,
            )
            cache.set(ckey, data)
        d = data.get("data") or {}
        if not isinstance(d, dict) or not d:
            return
        procs = [str(p) for p in (d.get("processes_created") or [])][:8]
        dns = [str(x.get("hostname") if isinstance(x, dict) else x) for x in (d.get("dns_lookups") or [])][:8]
        ips = [str(x.get("destination_ip") if isinstance(x, dict) else x) for x in (d.get("ip_traffic") or [])][:8]
        files_written = [str(f) for f in (d.get("files_written") or [])][:8]
        reg_set = [str(r.get("key") if isinstance(r, dict) else r) for r in (d.get("registry_keys_set") or [])][:6]
        mitre = [str(m.get("id") if isinstance(m, dict) else m) for m in (d.get("mitre_attack_techniques") or [])][:8]
        if any((procs, dns, ips, files_written, reg_set, mitre)):
            bundle.metadata["vt_behaviour"] = {
                "processes_created": procs,
                "dns_lookups": dns,
                "ip_traffic": ips,
                "files_written": files_written,
                "registry_keys_set": reg_set,
                "mitre_techniques": mitre,
            }
    except Exception:
        return


def _lookup_abuseipdb(bundle: ArtifactBundle, ip: str, cfg: RuntimeConfig, cache: LookupCache) -> None:
    ckey = f"aip:{ip}"
    try:
        data = cache.get(ckey)
        if data is None:
            url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={urllib.parse.quote(ip)}&maxAgeInDays=90"
            headers = {"Key": cfg.abuseipdb_api_key or "", "Accept": "application/json"}
            data = _http_json(url, headers=headers, timeout=cfg.http_timeout)
            cache.set(ckey, data)
        info = data.get("data") or {}
        score = int(info.get("abuseConfidenceScore", 0))
        reports = int(info.get("totalReports", 0))
        intel = bundle.metadata.setdefault("intel_summary", {})
        intel["abuseipdb"] = {
            "score": score,
            "reports": reports,
            "isp": info.get("isp"),
            "country": info.get("countryCode"),
            "usage_type": info.get("usageType"),
            "domain": info.get("domain"),
        }
        if score >= 25:
            bundle.add_signal(
                Signal(
                    signal_id=f"{bundle.artifact_id[:12]}:abuseipdb",
                    category="reputation",
                    source="abuseipdb",
                    title=f"AbuseIPDB Score: {score}% ({reports} reports)",
                    description=f"ISP: {info.get('isp', 'unknown')}, Country: {info.get('countryCode', 'unknown')}.",
                    severity=min(1.0, score / 100.0),
                    weight=category_weight(bundle.artifact_type, "reputation"),
                    reliability=source_reliability("abuseipdb"),
                    direction="malicious",
                    evidence_ref=f"abuseipdb:{ip}",
                    metadata={"engine_hits": 3 if score >= 80 and reports >= 5 else 1},
                )
            )
        elif reports == 0:
            bundle.add_signal(
                Signal(
                    signal_id=f"{bundle.artifact_id[:12]}:abuseipdb_clean",
                    category="reputation",
                    source="abuseipdb",
                    title="AbuseIPDB Clean (0 reports)",
                    description="No abuse reports in the last 90 days.",
                    severity=0.45,
                    weight=category_weight(bundle.artifact_type, "reputation"),
                    reliability=source_reliability("abuseipdb"),
                    direction="benign",
                    evidence_ref=f"abuseipdb:{ip}",
                )
            )
        bundle.mark_succeeded("abuseipdb")
    except Exception as exc:
        bundle.mark_failed("abuseipdb", str(exc))


def _lookup_rdap_domain(bundle: ArtifactBundle, domain: str, cfg: RuntimeConfig, cache: LookupCache) -> None:
    from .utils import registrable_domain

    reg_dom = registrable_domain(domain)
    ckey = f"rdap:{reg_dom}"
    try:
        data = cache.get(ckey)
        if data is None:
            url = f"https://rdap.org/domain/{urllib.parse.quote(reg_dom)}"
            data = _http_json(url, timeout=cfg.http_timeout)
            cache.set(ckey, data)
        events = data.get("events") or []
        reg_date = None
        for ev in events:
            if ev.get("eventAction") == "registration" and ev.get("eventDate"):
                reg_date = ev["eventDate"]
                break
        if not reg_date:
            bundle.mark_no_data("rdap")
            return
        dt = datetime.fromisoformat(reg_date.replace("Z", "+00:00"))
        age_days = (datetime.now(timezone.utc) - dt).days
        bundle.metadata["domain_age_days"] = age_days
        if age_days < 30:
            bundle.add_signal(
                Signal(
                    signal_id=f"{bundle.artifact_id[:12]}:rdap_new_domain",
                    category="anomaly",
                    source="domain_age",
                    title=f"Newly Registered Domain ({age_days} days old)",
                    description=f"Registered on {dt.date().isoformat()}. New domains carry higher phishing/C2 risk.",
                    severity=0.68,
                    weight=category_weight(bundle.artifact_type, "anomaly"),
                    reliability=source_reliability("domain_age"),
                    direction="malicious",
                    evidence_ref=f"rdap:{domain}",
                )
            )
        elif age_days >= 365 * 2:
            bundle.add_signal(
                Signal(
                    signal_id=f"{bundle.artifact_id[:12]}:rdap_established",
                    category="reputation",
                    source="domain_age",
                    title=f"Established Domain ({age_days} days old)",
                    description=f"Registered on {dt.date().isoformat()}.",
                    severity=0.35,
                    weight=category_weight(bundle.artifact_type, "reputation"),
                    reliability=source_reliability("domain_age"),
                    direction="benign",
                    evidence_ref=f"rdap:{domain}",
                )
            )
        bundle.mark_succeeded("rdap")
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            bundle.mark_no_data("rdap")
        else:
            bundle.mark_failed("rdap", f"HTTP {exc.code}")
    except Exception as exc:
        bundle.mark_failed("rdap", str(exc))


def _lookup_threatfox(bundle: ArtifactBundle, ioc: str, cfg: RuntimeConfig, cache: LookupCache) -> None:
    """abuse.ch ThreatFox IOC search (free; shares ABUSECH_AUTH_KEY)."""
    ckey = f"tf:{ioc}"
    try:
        data = cache.get(ckey)
        if data is None:
            headers = {"Content-Type": "application/json"}
            if cfg.abusech_auth_key:
                headers["Auth-Key"] = cfg.abusech_auth_key
            body = json.dumps({"query": "search_ioc", "search_term": ioc}).encode("utf-8")
            data = _http_json("https://threatfox-api.abuse.ch/api/v1/", method="POST", headers=headers, body=body, timeout=cfg.http_timeout)
            cache.set(ckey, data)
        status = data.get("query_status")
        if status == "ok" and data.get("data"):
            hit = data["data"][0]
            malware = hit.get("malware_printable") or hit.get("malware") or "unknown"
            conf_lvl = int(hit.get("confidence_level", 75))
            bundle.add_signal(
                Signal(
                    signal_id=f"{bundle.artifact_id[:12]}:threatfox_hit",
                    category="reputation",
                    source="threatfox",
                    title=f"ThreatFox IOC Match: {malware}",
                    description=f"Threat type: {hit.get('threat_type', 'unknown')} (confidence {conf_lvl}%).",
                    severity=min(1.0, max(0.70, conf_lvl / 100.0)),
                    weight=category_weight(bundle.artifact_type, "reputation"),
                    reliability=0.90,
                    direction="malicious",
                    evidence_ref="threatfox",
                    metadata={"engine_hits": 3 if conf_lvl >= 75 else 1, "malware": malware},
                )
            )
            bundle.mark_succeeded("threatfox")
        elif status == "no_result":
            bundle.mark_no_data("threatfox")
        else:
            bundle.mark_failed("threatfox", str(status))
    except Exception as exc:
        bundle.mark_failed("threatfox", str(exc))


def _lookup_otx(bundle: ArtifactBundle, endpoint: str, ckey: str, cfg: RuntimeConfig, cache: LookupCache) -> None:
    """AlienVault OTX passive pulse lookup (free OTX_API_KEY)."""
    try:
        data = cache.get(ckey)
        if data is None:
            headers = {"X-OTX-API-KEY": cfg.otx_api_key or ""}
            data = _http_json(f"https://otx.alienvault.com/api/v1/indicators/{endpoint}", headers=headers, timeout=cfg.http_timeout)
            cache.set(ckey, data)
        pulse_info = data.get("pulse_info") or {}
        pulses = pulse_info.get("count", 0)
        pulse_names = [p.get("name") for p in (pulse_info.get("pulses") or []) if isinstance(p, dict) and p.get("name")][:5]
        if pulses and int(pulses) > 0:
            intel = bundle.metadata.setdefault("intel_summary", {})
            intel["otx"] = {"pulses": int(pulses), "names": pulse_names}
            bundle.add_signal(
                Signal(
                    signal_id=f"{bundle.artifact_id[:12]}:otx_pulses",
                    category="reputation",
                    source="otx",
                    title=f"AlienVault OTX: Found in {pulses} Threat Pulse(s)",
                    description="Indicator appears in community threat-intelligence pulses.",
                    severity=min(0.92, 0.50 + 0.08 * min(6, int(pulses))),
                    weight=category_weight(bundle.artifact_type, "reputation"),
                    reliability=0.80,
                    direction="malicious",
                    evidence_ref=f"otx:{endpoint}",
                    metadata={"pulse_count": int(pulses)},
                )
            )
            bundle.mark_succeeded("otx")
        else:
            bundle.mark_no_data("otx")
    except Exception as exc:
        bundle.mark_failed("otx", str(exc))


def _lookup_urlscan(bundle: ArtifactBundle, domain: str, cfg: RuntimeConfig, cache: LookupCache, *, url: str = "") -> None:
    """urlscan.io search-only passive lookup (exact URL first when given, falling back to domain)."""
    clean_url = (url or "").strip()
    parsed_u = urllib.parse.urlparse(clean_url) if clean_url else None
    has_path = bool(parsed_u and ((parsed_u.path and parsed_u.path != "/") or parsed_u.query))
    headers = {"API-Key": cfg.urlscan_api_key or ""}

    def _search(query_str: str, ckey: str) -> List[Dict[str, Any]]:
        data = cache.get(ckey)
        if data is None:
            q = urllib.parse.quote(query_str)
            data = _http_json(f"https://urlscan.io/api/v1/search/?q={q}&size=5", headers=headers, timeout=cfg.http_timeout)
            cache.set(ckey, data)
        return data.get("results") or []

    try:
        results: List[Dict[str, Any]] = []
        match_scope = "domain"
        if clean_url and has_path and len(clean_url) <= 300:
            # Escape double quotes in URL for urlscan Elastic query syntax; fall back to domain on 400/error
            esc_u = clean_url.replace('"', "").replace("\\", "")
            try:
                results = _search(f'page.url:"{esc_u}" OR task.url:"{esc_u}"', f"us:url:{clean_url}")
                if results:
                    match_scope = "exact_url"
            except Exception:
                results = []
        if not results:
            results = _search(f"domain:{domain}", f"us:{domain}")
            if clean_url and has_path:
                match_scope = "domain_fallback"

        if not results:
            intel = bundle.metadata.setdefault("intel_summary", {})
            intel["urlscan"] = {
                "domain": domain,
                "queried_url": clean_url,
                "match_scope": match_scope,
                "total": 0,
                "malicious": 0,
                "report_url": f"https://urlscan.io/search/#{urllib.parse.quote(clean_url or ('domain:' + domain))}",
                "screenshot_url": "",
            }
            bundle.mark_no_data("urlscan")
            return

        mal_hits = sum(1 for r in results if (r.get("verdicts") or {}).get("overall", {}).get("malicious"))
        latest = results[0] if isinstance(results[0], dict) else {}
        page = latest.get("page") or {}
        task = latest.get("task") or {}
        uuid_val = str(task.get("uuid") or latest.get("_id") or "").strip()
        report_url = f"https://urlscan.io/result/{uuid_val}/" if uuid_val else ""
        screenshot_url = str(latest.get("screenshot") or (f"https://urlscan.io/screenshots/{uuid_val}.png" if uuid_val else ""))

        intel = bundle.metadata.setdefault("intel_summary", {})
        intel["urlscan"] = {
            "domain": domain,
            "queried_url": clean_url,
            "match_scope": match_scope,
            "total": len(results),
            "malicious": mal_hits,
            "title": str(page.get("title") or "")[:140],
            "ip": str(page.get("ip") or ""),
            "asn": str(page.get("asnname") or page.get("asn") or "")[:100],
            "country": str(page.get("country") or ""),
            "server": str(page.get("server") or "")[:80],
            "scan_time": str(task.get("time") or "")[:32],
            "report_url": report_url,
            "screenshot_url": screenshot_url,
        }

        if mal_hits > 0:
            bundle.add_signal(
                Signal(
                    signal_id=f"{bundle.artifact_id[:12]}:urlscan_mal",
                    category="reputation",
                    source="urlscan",
                    title=f"urlscan.io Historical Verdict: {mal_hits}/{len(results)} Malicious",
                    description="Passive urlscan.io search matched prior malicious scan(s).",
                    severity=min(0.95, 0.70 + 0.08 * mal_hits),
                    weight=category_weight(bundle.artifact_type, "reputation"),
                    reliability=0.86,
                    direction="malicious",
                    evidence_ref=report_url or f"urlscan:{domain}",
                )
            )
        else:
            bundle.add_signal(
                Signal(
                    signal_id=f"{bundle.artifact_id[:12]}:urlscan_clean",
                    category="reputation",
                    source="urlscan",
                    title=f"urlscan.io Passive History: 0/{len(results)} Malicious",
                    description=f"Found {len(results)} historical scan(s) for {domain} with no malicious verdicts.",
                    severity=0.35,
                    weight=0.60,
                    reliability=0.78,
                    direction="benign",
                    evidence_ref=report_url or f"urlscan:{domain}",
                    metadata={"baseline_clean": True},
                )
            )
        bundle.metadata["urlscan_total"] = len(results)
        bundle.mark_succeeded("urlscan")
    except Exception as exc:
        bundle.mark_failed("urlscan", str(exc))
