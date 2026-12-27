"""IOC defanging/export (text, CSV, STIX 2.1) and MITRE ATT&CK technique mapping."""

from __future__ import annotations

import csv
import io
import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Set, Tuple

# (substring match in signal title/ref/source, ATT&CK ID, name)
MITRE_RULES: List[Tuple[Tuple[str, ...], str, str]] = [
    (("powershell", "encoded command", "downloadstring", "download & execute"), "T1059.001", "PowerShell"),
    (("javascript activex", "wscript.shell", "open_me.js", ".js"), "T1059.007", "JavaScript"),
    (("vbscript", "createobject"), "T1059.005", "Visual Basic"),
    (("reverse shell", "pipe-to-shell"), "T1059.004", "Unix Shell"),
    (("vba macro", "macro auto-execution"), "T1566.001", "Spearphishing Attachment"),
    (("external relationship", "remote template"), "T1221", "Template Injection"),
    (("base64", "hex-escaped", "packed", "single-line", "high shannon entropy", "packer"), "T1027", "Obfuscated Files or Information"),
    (("persistence", "schtasks", "run key", "crontab"), "T1547.001", "Registry Run Keys / Startup Folder"),
    (("suspicious windows api", "virtualallocex", "rwx segment"), "T1055", "Process Injection"),
    (("lolbin", "certutil", "mshta", "rundll32", "regsvr32", "bitsadmin"), "T1218", "System Binary Proxy Execution"),
    (("double extension", "extension mismatch", "masquerad"), "T1036.007", "Double File Extension"),
    (("html link text", "phishing keywords", "punycode", "urlhaus", "userinfo trick"), "T1566.002", "Spearphishing Link"),
    (("multi-cue phishing", "credential / sensitive", "display-name brand spoofing", "bec"), "T1566", "Phishing"),
    (("pdf embedded javascript", "pdf auto-execute", "/launch"), "T1204.002", "Malicious File"),
    (("zip-slip", "path traversal"), "T1006", "Direct Volume Access / Traversal"),
    (("password-protected archive", "encrypted archive"), "T1027.009", "Embedded Payloads / Encrypted Archive"),
    (("hidden iframe", "meta-refresh"), "T1189", "Drive-by Compromise"),
]


def defang(value: str) -> str:
    """Safely defang URLs, domains, IPs, and email addresses for sharing."""
    s = value.strip()
    s = s.replace("https://", "hxxps[:]//").replace("http://", "hxxp[:]//")
    s = s.replace(".", "[.]")
    return s


def _walk_dicts(node: Dict[str, Any]):
    yield node
    for child in node.get("children") or []:
        yield from _walk_dicts(child)


def collect_iocs(result_dict: Dict[str, Any]) -> Dict[str, List[str]]:
    """Collect deduplicated IOCs across the entire nested triage tree."""
    sha256: Set[str] = set()
    md5: Set[str] = set()
    urls: Set[str] = set()
    domains: Set[str] = set()
    ips: Set[str] = set()
    senders: Set[str] = set()

    for node in _walk_dicts(result_dict):
        meta = node.get("metadata") or {}
        if meta.get("sha256"):
            sha256.add(str(meta["sha256"]).lower())
        if meta.get("md5"):
            md5.add(str(meta["md5"]).lower())
        atype = node.get("artifact_type")
        name = str(node.get("display_name") or "")
        aid = str(node.get("artifact_id") or "")
        if atype == "url" and name.startswith(("http://", "https://")):
            urls.add(name)
        elif atype == "domain" and "." in name:
            domains.add(name.lower())
        elif atype == "ip" and name:
            ips.add(name)
        elif atype == "hash" and aid.startswith("hash:"):
            h = aid.split(":", 1)[1].lower()
            if len(h) == 64:
                sha256.add(h)
            elif len(h) == 32:
                md5.add(h)
        if meta.get("hostname"):
            domains.add(str(meta["hostname"]).lower())
        if meta.get("from"):
            senders.add(str(meta["from"]))
        for u in meta.get("extracted_urls") or []:
            urls.add(str(u))
        for u in meta.get("pdf_uris") or []:
            if str(u).startswith(("http://", "https://")):
                urls.add(str(u))
        nested = meta.get("iocs") or {}
        if isinstance(nested, dict):
            for u in nested.get("urls") or []:
                urls.add(str(u))
            for d in nested.get("domains") or []:
                domains.add(str(d).lower())
            for ip in nested.get("ips") or []:
                ips.add(str(ip))

    return {
        "sha256": sorted(sha256),
        "md5": sorted(md5),
        "urls": sorted(urls),
        "domains": sorted(domains),
        "ips": sorted(ips),
        "senders": sorted(senders),
    }


def format_iocs_defanged_text(iocs: Dict[str, List[str]]) -> str:
    lines: List[str] = []
    for k in ("sha256", "md5", "urls", "domains", "ips", "senders"):
        vals = iocs.get(k) or []
        if not vals:
            continue
        lines.append(f"[{k.upper()}]")
        for v in vals:
            lines.append(defang(v) if k in {"urls", "domains", "ips", "senders"} else v)
        lines.append("")
    return "\n".join(lines).strip() or "No IOCs extracted."


def format_iocs_csv(iocs: Dict[str, List[str]]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["type", "value", "defanged"])
    for k in ("sha256", "md5", "urls", "domains", "ips", "senders"):
        for v in iocs.get(k) or []:
            df = defang(v) if k in {"urls", "domains", "ips", "senders"} else v
            writer.writerow([k, v, df])
    return buf.getvalue()


def format_iocs_stix(iocs: Dict[str, List[str]], name: str = "triagetool") -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    objects: List[Dict[str, Any]] = []

    def _add(pattern: str, label: str) -> None:
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": f"indicator--{uuid.uuid4()}",
            "created": now,
            "modified": now,
            "name": f"{name}: {label}",
            "pattern": pattern,
            "pattern_type": "stix",
            "valid_from": now,
        })

    for h in iocs.get("sha256") or []:
        _add(f"[file:hashes.'SHA-256' = '{h}']", "sha256")
    for h in iocs.get("md5") or []:
        _add(f"[file:hashes.MD5 = '{h}']", "md5")
    for u in iocs.get("urls") or []:
        esc = u.replace("'", "\\'")
        _add(f"[url:value = '{esc}']", "url")
    for d in iocs.get("domains") or []:
        _add(f"[domain-name:value = '{d}']", "domain")
    for ip in iocs.get("ips") or []:
        _add(f"[ipv4-addr:value = '{ip}']", "ip")

    bundle = {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects,
    }
    return json.dumps(bundle, indent=2)


def map_mitre_techniques(result_dict: Dict[str, Any]) -> List[Dict[str, str]]:
    """Map malicious signals + sandbox reports (Hybrid Analysis / VT) to MITRE ATT&CK technique IDs."""
    found: Dict[str, Dict[str, str]] = {}
    for node in _walk_dicts(result_dict):
        for sig in node.get("signals") or []:
            if sig.get("direction") != "malicious":
                continue
            blob = " ".join([
                str(sig.get("title") or ""),
                str(sig.get("description") or ""),
                str(sig.get("evidence_ref") or ""),
                str(sig.get("source") or ""),
            ]).lower()
            for keywords, tid, tname in MITRE_RULES:
                if tid not in found and any(kw in blob for kw in keywords):
                    found[tid] = {
                        "id": tid,
                        "name": tname,
                        "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/",
                        "source": "static",
                    }
        # Merge dynamic MITRE ATT&CK techniques from Hybrid Analysis / VT sandbox reports
        meta = node.get("metadata") or {}
        sb = meta.get("sandbox_report") or {}
        if isinstance(sb, dict):
            for item in sb.get("mitre_attcks") or []:
                if isinstance(item, dict) and item.get("id"):
                    tid = str(item["id"]).strip()
                    found[tid] = {
                        "id": tid,
                        "name": str(item.get("name") or tid),
                        "tactic": str(item.get("tactic") or ""),
                        "url": str(item.get("url") or f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/"),
                        "source": str(item.get("source") or sb.get("engine") or "sandbox"),
                    }
        vtb = meta.get("vt_behaviour") or {}
        if isinstance(vtb, dict):
            for tid in vtb.get("mitre_techniques") or []:
                t = str(tid).strip()
                if t and t not in found:
                    found[t] = {
                        "id": t,
                        "name": t,
                        "url": f"https://attack.mitre.org/techniques/{t.replace('.', '/')}/",
                        "source": "virustotal",
                    }
    return sorted(found.values(), key=lambda x: x["id"])
