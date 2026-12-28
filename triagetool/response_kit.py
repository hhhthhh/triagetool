"""SOC / MSSP Respond & Hunt kit: Remediation Playbook, Client Email, KQL/SPL/M365, YARA & Sigma rules."""

from __future__ import annotations

import datetime
import re
import uuid
from typing import Any, Dict, List

from .enrichment import collect_iocs, map_mitre_techniques


def _esc_dq(val: str) -> str:
    return str(val).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ").replace("\r", " ")


def _esc_sq(val: str) -> str:
    return str(val).replace("'", "''").replace("\n", " ").replace("\r", " ")


def _yara_ident(name: str, sha256: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9_]", "_", name or "artifact").strip("_")[:32] or "artifact"
    if clean[0].isdigit():
        clean = f"s_{clean}"
    suffix = (sha256[:8] if sha256 else "00000000")
    return f"triagetool_{clean}_{suffix}"


def _extract_sandbox_artifacts(result_dict: Dict[str, Any]) -> Dict[str, List[str]]:
    meta = result_dict.get("metadata") or {}
    sb = meta.get("sandbox_report") or {}
    vtb = meta.get("vt_behaviour") or {}

    procs = list(sb.get("processes") or []) + list(vtb.get("processes_created") or [])
    reg_keys = list(sb.get("registry_keys") or [])
    net_hits = list(sb.get("network_attempts") or [])
    susp = list(sb.get("suspicious_indicators") or [])
    domains = list(sb.get("domains") or []) + list(vtb.get("dns_lookups") or [])
    hosts = list(sb.get("hosts") or [])
    pcap_eps = list((sb.get("pcap") or {}).get("endpoints") or [])

    # Also gather attachment hashes/indicators from email bundle detonation
    for a in (sb.get("artifacts") or []):
        if isinstance(a, dict) and isinstance(a.get("detonation"), dict):
            det = a["detonation"]
            procs.extend(det.get("processes") or [])
            reg_keys.extend(det.get("registry_keys") or [])
            net_hits.extend(det.get("network_attempts") or [])
            susp.extend(det.get("suspicious_indicators") or [])
            pcap_eps.extend((det.get("pcap") or {}).get("endpoints") or [])

    def _dedupe(items: List[str], limit: int = 12) -> List[str]:
        seen = set()
        out = []
        for x in items:
            s = str(x).strip()
            if s and s not in seen:
                seen.add(s)
                out.append(s)
            if len(out) >= limit:
                break
        return out

    return {
        "processes": _dedupe(procs),
        "registry_keys": _dedupe(reg_keys),
        "network_attempts": _dedupe(net_hits),
        "suspicious_indicators": _dedupe(susp),
        "domains": _dedupe(domains),
        "hosts": _dedupe(hosts),
        "pcap_endpoints": _dedupe(pcap_eps),
    }


def _build_checklist(atype: str, verdict: str, has_sandbox_net: bool, has_reg: bool) -> List[str]:
    high = verdict in {"MALICIOUS", "HIGH_RISK"}
    steps: List[str] = []
    if atype == "email":
        steps.append(
            "Purge matching emails across all mailboxes using the M365 Compliance Search command below."
            if high else "Review matching emails across mailboxes and quarantine if user reports unexpected delivery."
        )
        steps.append("Block sender address and sending domain in your email gateway / Tenant Allow-Block List.")
        steps.append("Check sign-in logs for any recipient who clicked embedded links and revoke active sessions / reset MFA if compromised.")
        steps.append("Search endpoints (KQL / Splunk) for any downloaded attachment hashes.")
    elif atype in {"binary", "script", "archive", "document"}:
        steps.append(
            "Isolate affected host(s) in EDR and block the SHA-256 hash globally."
            if high else "Verify file provenance with the user/owner before allowing execution."
        )
        steps.append("Hunt across all endpoints for the SHA-256/MD5 hashes and observed process command lines.")
        if has_reg:
            steps.append("Inspect and remove observed persistence registry keys (e.g. CurrentVersion\\Run) on impacted hosts.")
        if has_sandbox_net:
            steps.append("Block contacted/attempted C2 IPs and domains at the firewall and DNS resolver; check proxy logs for prior beacons.")
        steps.append("Deploy the generated YARA and Sigma rules to EDR/SIEM for ongoing detection.")
    else:
        steps.append(
            "Block the indicator (URL/domain/IP) at web proxy, DNS sinkhole, and perimeter firewall."
            if high else "Monitor proxy and DNS logs for connections to this indicator before blocking."
        )
        steps.append("Hunt firewall, DNS, and EDR network logs for any internal hosts that communicated with it in the last 30 days.")
        steps.append("If credentials may have been submitted on a phishing page, force password reset and revoke sessions.")
    return steps


def _collect_all_signals(node: Dict[str, Any], prefix: str = "") -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for s in (node.get("signals") or []):
        item = dict(s)
        if prefix:
            item["_scope"] = prefix
        out.append(item)
    for child in (node.get("children") or []):
        cname = str(child.get("display_name") or "attachment")
        out.extend(_collect_all_signals(child, prefix=cname))
    return out


def _build_client_email(
    result_dict: Dict[str, Any],
    iocs: Dict[str, List[str]],
    checklist: List[str],
) -> str:
    meta = result_dict.get("metadata") or {}
    client = meta.get("client_name") or "[Client Name]"
    name = result_dict.get("display_name") or "submitted artifact"
    atype = result_dict.get("artifact_type") or "artifact"
    verdict = result_dict.get("verdict") or "SUSPICIOUS"
    score = float(result_dict.get("risk_score") or 0.0)
    conf = round(float(result_dict.get("confidence") or 0.0) * 100)

    all_sigs = _collect_all_signals(result_dict)
    all_sigs.sort(
        key=lambda s: float(s.get("severity", 0)) * float(s.get("weight", 0.5)) * float(s.get("reliability", 0.7)),
        reverse=True,
    )

    findings: List[str] = []
    seen_titles: set[str] = set()

    def _add_sig(s: Dict[str, Any]) -> None:
        title = str(s.get("title") or "").strip()
        if not title or title in seen_titles:
            return
        seen_titles.add(title)
        src = str(s.get("source") or "analyzer")
        scope = f" ({s['_scope']})" if s.get("_scope") else ""
        ref = str(s.get("evidence_ref") or "").strip()
        ref_note = f" — ref: {ref}" if ref and not ref.startswith(("signatures:clean", "sandbox:clean")) else ""
        findings.append(f"[{src}]{scope} {title}{ref_note}")

    # 1. Prioritize malicious signals (root + children)
    for s in all_sigs:
        if s.get("direction") == "malicious":
            _add_sig(s)
        if len(findings) >= 5:
            break

    # 2. Include confirmed Threat-Intel & Sandbox associations (signer, family, ISP, sandbox verdict)
    intel = meta.get("intel_summary") or {}
    if intel.get("virustotal"):
        vt = intel["virustotal"]
        vt_parts = [f"{vt.get('malicious', 0)}/{vt.get('total', 0)} detections"]
        if vt.get("threat_label"):
            vt_parts.append(f"label: {vt['threat_label']}")
        if vt.get("signers"):
            vt_parts.append(f"signer: {vt['signers']} ({'verified' if vt.get('signed_verified') else 'unverified'})")
        findings.append(f"[virustotal] {', '.join(vt_parts)}")
    if intel.get("malwarebazaar"):
        mb = intel["malwarebazaar"]
        findings.append(f"[malwarebazaar] Family: {mb.get('signature') or 'Match'} (tags: {', '.join(mb.get('tags') or []) or 'none'})")
    if intel.get("abuseipdb"):
        a = intel["abuseipdb"]
        findings.append(f"[abuseipdb] Confidence {a.get('score', 0)}% ({a.get('reports', 0)} reports) — ISP: {a.get('isp') or 'unknown'} ({a.get('country') or '?'})")
    if intel.get("urlscan"):
        us = intel["urlscan"]
        findings.append(
            f"[urlscan.io] {us.get('malicious', 0)}/{us.get('total', 0)} historical scans malicious"
            + (f" — IP: {us['ip']}" if us.get("ip") else "")
            + (f" ({us['asn']})" if us.get("asn") else "")
            + (f" — {us['report_url']}" if us.get("report_url") else "")
        )

    sb = meta.get("sandbox_report") or {}
    if sb:
        sb_eng = sb.get("engine") or "sandbox"
        sb_v = str(sb.get("verdict") or sb.get("state") or "completed").upper()
        sb_extra = []
        if sb.get("network_attempts"):
            sb_extra.append(f"network attempts: {', '.join(sb['network_attempts'][:2])}")
        if sb.get("registry_keys"):
            sb_extra.append(f"registry: {', '.join(sb['registry_keys'][:2])}")
        if sb.get("risk_assessment", {}).get("vx_family"):
            sb_extra.append(f"family: {sb['risk_assessment']['vx_family']}")
        detail = f" ({'; '.join(sb_extra)})" if sb_extra else ""
        findings.append(f"[{sb_eng}] Sandbox verdict: {sb_v}{detail}")

    # 3. If benign/low-risk or fewer than 3 findings, include top supporting benign/verification signals
    if len(findings) < 3:
        for s in all_sigs:
            if s.get("direction") != "malicious":
                _add_sig(s)
            if len(findings) >= 4:
                break

    findings_block = (
        "\n".join(f"  - {line}" for line in findings[:7])
        if findings
        else "  - Insufficient telemetry collected; manual review recommended."
    )
    actions_block = "\n".join(f"  {i + 1}. {step}" for i, step in enumerate(checklist[:4]))
    sha = (iocs.get("sha256") or [""])[0]

    return (
        f"Subject: Security Triage Update — {name} ({verdict})\n\n"
        f"Hi {client} Team,\n\n"
        f"We completed triage analysis on the {atype} '{name}'"
        + (f" (SHA-256: {sha[:16]}…)" if sha else "")
        + f".\n\n"
        f"Assessment:\n"
        f"  - Verdict: {verdict} (Risk Score: {score:.2f}/10, Confidence: {conf}%)\n"
        f"  - Recommended Action: {result_dict.get('recommended_action', 'MANUAL_REVIEW')}\n\n"
        f"Key Findings:\n{findings_block}\n\n"
        f"Recommended / Taken Actions:\n{actions_block}\n\n"
        f"Please let us know if you need us to expand the hunt across additional endpoints or mailboxes.\n\n"
        f"Best regards,\nSOC Triage Team"
    )


def _build_kql(
    result_dict: Dict[str, Any],
    iocs: Dict[str, List[str]],
    sb: Dict[str, List[str]],
) -> str:
    blocks: List[str] = []
    hashes = iocs.get("sha256") or []
    domains = sorted(set((iocs.get("domains") or []) + sb["domains"]))[:15]
    ips = sorted(set((iocs.get("ips") or []) + sb["hosts"]))[:15]
    senders = iocs.get("senders") or []
    subject = str((result_dict.get("metadata") or {}).get("subject") or "").strip()

    if hashes:
        hlist = ", ".join(f'"{_esc_dq(h)}"' for h in hashes[:10])
        blocks.append(
            "// Hunt file hashes (Defender XDR / Sentinel)\n"
            f"union DeviceFileEvents, DeviceProcessEvents, DeviceImageLoadEvents\n"
            f"| where Timestamp > ago(30d)\n"
            f"| where SHA256 in ({hlist})\n"
            f"| project Timestamp, DeviceName, ActionType, FileName, FolderPath, InitiatingProcessCommandLine, SHA256"
        )
    if domains or ips:
        conds = []
        if domains:
            dlist = ", ".join(f'"{_esc_dq(d)}"' for d in domains)
            conds.append(f"RemoteUrl has_any ({dlist})")
        if ips:
            ilist = ", ".join(f'"{_esc_dq(i)}"' for i in ips)
            conds.append(f"RemoteIP in ({ilist})")
        blocks.append(
            "// Hunt network connections (Defender XDR / Sentinel)\n"
            f"DeviceNetworkEvents\n"
            f"| where Timestamp > ago(30d)\n"
            f"| where {' or '.join(conds)}\n"
            f"| project Timestamp, DeviceName, InitiatingProcessFileName, RemoteIP, RemotePort, RemoteUrl"
        )
    if sb["registry_keys"]:
        rlist = ", ".join(f'"{_esc_dq(r)}"' for r in sb["registry_keys"][:8])
        blocks.append(
            "// Hunt observed persistence registry keys\n"
            f"DeviceRegistryEvents\n"
            f"| where Timestamp > ago(30d)\n"
            f"| where RegistryKey has_any ({rlist})\n"
            f"| project Timestamp, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData"
        )
    if result_dict.get("artifact_type") == "email" or senders or subject:
        ec = []
        if senders:
            slist = ", ".join(f'"{_esc_dq(s)}"' for s in senders[:8])
            ec.append(f"SenderFromAddress in~ ({slist})")
        if subject:
            ec.append(f'Subject contains "{_esc_dq(subject[:80])}"')
        if ec:
            blocks.append(
                "// Hunt matching emails (Defender for Office 365)\n"
                f"EmailEvents\n"
                f"| where Timestamp > ago(14d)\n"
                f"| where {' or '.join(ec)}\n"
                f"| project Timestamp, SenderFromAddress, RecipientEmailAddress, Subject, DeliveryAction, NetworkMessageId"
            )
    if not blocks:
        blocks.append("// No hash, network, registry, or email IOCs extracted for KQL hunting.")
    return "\n\n".join(blocks)


def _build_splunk(
    result_dict: Dict[str, Any],
    iocs: Dict[str, List[str]],
    sb: Dict[str, List[str]],
) -> str:
    terms: List[str] = []
    for h in (iocs.get("sha256") or [])[:8]:
        terms.append(f'"{_esc_dq(h)}"')
    for d in sorted(set((iocs.get("domains") or []) + sb["domains"]))[:10]:
        terms.append(f'"{_esc_dq(d)}"')
    for ip in sorted(set((iocs.get("ips") or []) + sb["hosts"]))[:10]:
        terms.append(f'"{_esc_dq(ip)}"')
    for s in (iocs.get("senders") or [])[:6]:
        terms.append(f'"{_esc_dq(s)}"')
    for r in sb["registry_keys"][:5]:
        terms.append(f'"{_esc_dq(r)}"')
    if not terms:
        return "# No IOCs extracted for Splunk SPL hunting."
    joined = " OR ".join(terms)
    return (
        f"index=* earliest=-30d ({joined})\n"
        f"| stats count min(_time) as first_seen max(_time) as last_seen values(sourcetype) as sourcetypes by host\n"
        f"| convert ctime(first_seen) ctime(last_seen)\n"
        f"| sort - count"
    )


def _build_m365_purge(result_dict: Dict[str, Any], iocs: Dict[str, List[str]]) -> str:
    meta = result_dict.get("metadata") or {}
    senders = iocs.get("senders") or []
    subject = str(meta.get("subject") or "").strip()
    urls = (iocs.get("urls") or [])[:5]
    if result_dict.get("artifact_type") != "email" and not senders:
        return ""

    search_name = f"TriagePurge_{datetime.date.today().strftime('%Y%m%d')}"
    query_parts = []
    if senders:
        query_parts.append(f"From:{senders[0]}")
    if subject:
        query_parts.append(f'Subject:"{_esc_dq(subject[:80])}"')
    cquery = " AND ".join(query_parts) or 'Subject:"Suspicious Message"'

    lines = [
        "# Connect-IPPSSession  # (Microsoft Purview Compliance PowerShell)",
        f'New-ComplianceSearch -Name "{search_name}" -ExchangeLocation All -ContentMatchQuery \'{_esc_sq(cquery)}\'',
        f'Start-ComplianceSearch -Identity "{search_name}"',
        f'# Verify hit count before purging: Get-ComplianceSearch -Identity "{search_name}" | Format-List Items, Size, Status',
        f'New-ComplianceSearchAction -SearchName "{search_name}" -Purge -PurgeType SoftDelete -Confirm:$false',
    ]
    if senders:
        lines.append("")
        lines.append("# Connect-ExchangeOnline  # Block sender in Tenant Allow/Block List")
        s_entries = ",".join(f"'{_esc_sq(s)}'" for s in senders[:5])
        lines.append(f"New-TenantAllowBlockListItems -ListType Sender -Block -Entries {s_entries} -NoExpiration")
    if urls:
        u_entries = ",".join(f"'{_esc_sq(u)}'" for u in urls[:5])
        lines.append(f"New-TenantAllowBlockListItems -ListType Url -Block -Entries {u_entries} -NoExpiration")
    return "\n".join(lines)


def _build_yara_rule(
    result_dict: Dict[str, Any],
    iocs: Dict[str, List[str]],
    sb: Dict[str, List[str]],
    mitre: List[Dict[str, str]],
) -> str:
    meta = result_dict.get("metadata") or {}
    name = str(result_dict.get("display_name") or "sample")
    sha256 = (iocs.get("sha256") or [meta.get("sha256") or ""])[0]
    rule_name = _yara_ident(name, sha256)
    today = datetime.date.today().isoformat()
    mitre_ids = ", ".join(m["id"] for m in mitre[:8]) if mitre else "none"
    fmt = str(meta.get("detected_format") or "").lower()
    size_bytes = int(meta.get("size_bytes") or 0)
    bp = meta.get("binary_profile") or {}
    imphash = str(bp.get("imphash") or (meta.get("intel_summary") or {}).get("malwarebazaar", {}).get("imphash") or "")

    # Collect high-signal string indicators
    candidates: List[str] = []
    for u in (iocs.get("urls") or [])[:4]:
        candidates.append(u)
    for d in sorted(set((iocs.get("domains") or []) + sb["domains"]))[:4]:
        candidates.append(d)
    for ip in sorted(set((iocs.get("ips") or []) + sb["hosts"]))[:3]:
        candidates.append(ip)
    for r in sb["registry_keys"][:3]:
        candidates.append(r)
    for tok in sb["suspicious_indicators"][:4]:
        if len(tok) >= 4:
            candidates.append(tok)
    for cap_apis in (bp.get("capabilities") or {}).values():
        for api in (cap_apis or [])[:2]:
            candidates.append(str(api))

    # Deduplicate & keep printable strings >= 4 chars
    strings: List[str] = []
    seen = set()
    for c in candidates:
        s = str(c).strip()
        if len(s) >= 4 and s not in seen:
            seen.add(s)
            strings.append(s[:120])
        if len(strings) >= 12:
            break

    lines: List[str] = []
    if imphash and fmt in {"pe", "exe", "dll"}:
        lines.append('import "pe"')
        lines.append("")
    lines.append(f"rule {rule_name} {{")
    lines.append("    meta:")
    lines.append(f'        description = "Auto-generated by triagetool for {_esc_dq(name)}"')
    lines.append('        author = "triagetool"')
    lines.append(f'        date = "{today}"')
    lines.append(f'        verdict = "{_esc_dq(str(result_dict.get("verdict", "SUSPICIOUS")))}"')
    lines.append(f'        risk_score = "{float(result_dict.get("risk_score") or 0.0):.2f}"')
    if sha256:
        lines.append(f'        sha256 = "{_esc_dq(sha256)}"')
    lines.append(f'        mitre_attack = "{_esc_dq(mitre_ids)}"')

    if strings:
        lines.append("    strings:")
        for idx, s in enumerate(strings, 1):
            lines.append(f'        $s{idx} = "{_esc_dq(s)}" ascii wide nocase')

    conds: List[str] = []
    if fmt in {"pe", "exe", "dll"}:
        conds.append("uint16(0) == 0x5A4D")
    elif fmt == "elf":
        conds.append("uint32(0) == 0x464C457F")
    elif fmt == "pdf":
        conds.append("uint32(0) == 0x46445025")
    if size_bytes > 0:
        cap = max(1024 * 64, min(50 * 1024 * 1024, size_bytes * 4))
        conds.append(f"filesize < {cap}")

    if imphash and fmt in {"pe", "exe", "dll"} and strings:
        thresh = min(2, len(strings))
        conds.append(f'(pe.imphash() == "{imphash.lower()}" or {thresh} of ($s*))')
    elif strings:
        thresh = min(2, len(strings))
        conds.append(f"{thresh} of ($s*)")
    elif imphash and fmt in {"pe", "exe", "dll"}:
        conds.append(f'pe.imphash() == "{imphash.lower()}"')
    else:
        conds.append("false /* Add unique artifact strings or hashes before deploying */")

    lines.append("    condition:")
    lines.append(f"        {' and '.join(conds)}")
    lines.append("}")
    return "\n".join(lines)


def _build_sigma_rule(
    result_dict: Dict[str, Any],
    iocs: Dict[str, List[str]],
    sb: Dict[str, List[str]],
    mitre: List[Dict[str, str]],
) -> str:
    name = str(result_dict.get("display_name") or "artifact")
    aid = str(result_dict.get("artifact_id") or name)
    verdict = str(result_dict.get("verdict") or "SUSPICIOUS")
    level = "critical" if verdict == "MALICIOUS" else ("high" if verdict == "HIGH_RISK" else "medium")
    rule_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"triagetool:sigma:{aid}"))
    today = datetime.date.today().strftime("%Y/%m/%d")
    atype = str(result_dict.get("artifact_type") or "binary")

    # Choose best logsource category based on observed evidence
    has_reg = bool(sb["registry_keys"])
    has_net = bool(sb["domains"] or sb["hosts"] or iocs.get("domains") or iocs.get("ips"))
    has_proc = bool(sb["processes"] or sb["suspicious_indicators"])

    if has_reg:
        category, product = "registry_set", "windows"
    elif has_proc:
        category = "process_creation"
        product = "windows" if (atype == "binary" and name.lower().endswith((".exe", ".dll", ".bat", ".ps1", ".vbs"))) else "linux"
    elif has_net:
        category, product = "network_connection", "windows"
    else:
        category, product = "file_event", "windows"

    lines: List[str] = [
        f'title: "triagetool Detection — {_esc_dq(name)}"',
        f"id: {rule_id}",
        "status: experimental",
        f'description: "Auto-generated Sigma rule from triagetool triage/sandbox findings for {_esc_dq(name)} ({verdict})."',
        "author: triagetool",
        f"date: {today}",
    ]
    if mitre:
        lines.append("tags:")
        for m in mitre[:8]:
            lines.append(f"    - attack.{m['id'].lower()}")

    lines.extend([
        "logsource:",
        f"    category: {category}",
        f"    product: {product}",
        "detection:",
    ])

    sel_names: List[str] = []
    if has_reg:
        sel_names.append("selection_registry")
        lines.append("    selection_registry:")
        lines.append("        TargetObject|contains:")
        for rk in sb["registry_keys"][:6]:
            lines.append(f'            - "{_esc_dq(rk)}"')
    if has_proc:
        sel_names.append("selection_process")
        lines.append("    selection_process:")
        lines.append("        CommandLine|contains:")
        for tok in (sb["suspicious_indicators"] + sb["processes"])[:8]:
            lines.append(f'            - "{_esc_dq(tok)}"')
    if has_net and not has_reg:
        doms = sorted(set((iocs.get("domains") or []) + sb["domains"]))[:6]
        ips = sorted(set((iocs.get("ips") or []) + sb["hosts"]))[:6]
        if doms or ips:
            sel_names.append("selection_network")
            lines.append("    selection_network:")
            if ips:
                lines.append("        DestinationIp:")
                for ip in ips:
                    lines.append(f'            - "{_esc_dq(ip)}"')
            if doms:
                lines.append("        DestinationHostname|contains:")
                for d in doms:
                    lines.append(f'            - "{_esc_dq(d)}"')
    if not sel_names:
        sel_names.append("selection_file")
        lines.append("    selection_file:")
        sha = (iocs.get("sha256") or [""])[0]
        if sha:
            lines.append("        Hashes|contains:")
            lines.append(f'            - "{_esc_dq(sha)}"')
        else:
            lines.append("        TargetFilename|endswith:")
            lines.append(f'            - "{_esc_dq(name)}"')

    lines.append(f"    condition: {' or '.join(sel_names)}")
    lines.extend([
        "falsepositives:",
        "    - Authorized security testing or benign administrative scripts",
        f"level: {level}",
    ])
    return "\n".join(lines)


def _esc_xml(val: str) -> str:
    return (
        str(val)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("\n", " ")
        .replace("\r", " ")
    )


def _build_wazuh_dql(result_dict: Dict[str, Any], iocs: Dict[str, List[str]], sb: Dict[str, List[str]]) -> str:
    """Generate copy-pasteable Wazuh Dashboard / OpenSearch DQL hunt queries (Sysmon + FIM)."""
    hashes = (iocs.get("sha256") or [])[:5]
    ips = sorted(set((iocs.get("ips") or []) + sb["hosts"]))[:8]
    doms = sorted(set((iocs.get("domains") or []) + sb["domains"]))[:8]
    regs = sb["registry_keys"][:4]
    name = str(result_dict.get("display_name") or "artifact")

    clauses: List[str] = []
    for h in hashes:
        clauses.append(f'data.win.eventdata.hashes:*{h}* OR syscheck.sha256_after:"{h}"')
    for ip in ips:
        clauses.append(f'data.win.eventdata.destinationIp:"{_esc_dq(ip)}" OR data.dstip:"{_esc_dq(ip)}"')
    for d in doms:
        clauses.append(f'data.win.eventdata.queryName:"{_esc_dq(d)}" OR data.win.eventdata.destinationHostname:*{_esc_dq(d)}*')
    for rk in regs:
        leaf = rk.split("\\")[-1]
        if leaf:
            clauses.append(f'data.win.eventdata.targetObject:*{_esc_dq(leaf)}*')
    if not clauses:
        clauses.append(f'data.win.eventdata.image:*{_esc_dq(name)}* OR data.win.eventdata.commandLine:*{_esc_dq(name)}* OR syscheck.path:*{_esc_dq(name)}*')

    return "// Wazuh Dashboard (OpenSearch DQL) — Sysmon & FIM Fleet Hunt\n" + " OR\n".join(f"({c})" for c in clauses[:8])


def _build_wazuh_rule_xml(
    result_dict: Dict[str, Any],
    iocs: Dict[str, List[str]],
    sb: Dict[str, List[str]],
    mitre: List[Dict[str, Any]],
) -> str:
    """Generate a ready-to-paste Wazuh Manager custom rule snippet for /var/ossec/etc/rules/local_rules.xml."""
    name = str(result_dict.get("display_name") or "artifact")
    verdict = str(result_dict.get("verdict") or "SUSPICIOUS")
    level = 12 if verdict == "MALICIOUS" else (10 if verdict == "HIGH_RISK" else 7)
    hashes = (iocs.get("sha256") or [])[:4]
    ips = sorted(set((iocs.get("ips") or []) + sb["hosts"]))[:5]
    doms = sorted(set((iocs.get("domains") or []) + sb["domains"]))[:5]
    mitre_ids = [m["id"] for m in mitre[:4] if m.get("id")]

    mitre_xml = ""
    if mitre_ids:
        mitre_xml = "    <mitre>\n" + "".join(f"      <id>{_esc_xml(mid)}</id>\n" for mid in mitre_ids) + "    </mitre>\n"

    rules: List[str] = []
    rid = 100501
    if hashes:
        pat = "|".join(re.escape(h) for h in hashes)
        rules.append(
            f'  <rule id="{rid}" level="{level}">\n'
            f'    <if_group>sysmon_event1|syscheck</if_group>\n'
            f'    <match type="pcre2">(?i)({pat})</match>\n'
            f'    <description>triagetool: Known {verdict} file hash detected ({_esc_xml(name)})</description>\n'
            f'{mitre_xml}'
            f'  </rule>'
        )
        rid += 1
    if doms or ips:
        net_items = [re.escape(x) for x in (doms + ips)[:8]]
        pat = "|".join(net_items)
        rules.append(
            f'  <rule id="{rid}" level="{level}">\n'
            f'    <if_group>sysmon_event3|sysmon_event22|windows</if_group>\n'
            f'    <match type="pcre2">(?i)({pat})</match>\n'
            f'    <description>triagetool: Outbound connection/DNS to {verdict} C2 indicator ({_esc_xml(name)})</description>\n'
            f'{mitre_xml}'
            f'  </rule>'
        )
        rid += 1
    if not rules:
        rules.append(
            f'  <rule id="{rid}" level="{level}">\n'
            f'    <if_group>sysmon_event1|syscheck</if_group>\n'
            f'    <match>{_esc_xml(name)}</match>\n'
            f'    <description>triagetool: Suspicious artifact activity observed ({_esc_xml(name)})</description>\n'
            f'{mitre_xml}'
            f'  </rule>'
        )

    return (
        "<!-- Paste into /var/ossec/etc/rules/local_rules.xml and restart wazuh-manager -->\n"
        '<group name="triagetool,sysmon,">\n'
        + "\n".join(rules)
        + "\n</group>"
    )


def _build_blocklist(iocs: Dict[str, List[str]], sb: Dict[str, List[str]]) -> str:
    lines: List[str] = []
    ips = sorted(set((iocs.get("ips") or []) + sb["hosts"]))
    doms = sorted(set((iocs.get("domains") or []) + sb["domains"]))
    hashes = iocs.get("sha256") or []
    if hashes:
        lines.append("# SHA-256 Hashes (EDR Blocklist)")
        lines.extend(hashes)
    if doms:
        lines.append("# Domains (DNS Sinkhole / Proxy Block)")
        lines.extend(doms)
    if ips:
        lines.append("# IP Addresses (Firewall Block)")
        lines.extend(ips)
    return "\n".join(lines) if lines else "# No blockable hashes, domains, or IPs extracted."


def build_response_kit(result_dict: Dict[str, Any]) -> Dict[str, Any]:
    """Generate full Respond & Hunt package (Playbook, Client Email, KQL, SPL, M365, YARA, Sigma)."""
    iocs = collect_iocs(result_dict)
    mitre = map_mitre_techniques(result_dict)
    sb = _extract_sandbox_artifacts(result_dict)
    atype = str(result_dict.get("artifact_type") or "unknown")
    verdict = str(result_dict.get("verdict") or "SUSPICIOUS")

    checklist = _build_checklist(
        atype,
        verdict,
        has_sandbox_net=bool(sb["network_attempts"] or sb["domains"] or sb["hosts"] or sb["pcap_endpoints"]),
        has_reg=bool(sb["registry_keys"]),
    )
    safe_stem = re.sub(r"[^A-Za-z0-9._-]", "_", str(result_dict.get("display_name") or "artifact"))[:40] or "artifact"

    return {
        "checklist": checklist,
        "client_email": _build_client_email(result_dict, iocs, checklist),
        "blocklist": _build_blocklist(iocs, sb),
        "kql": _build_kql(result_dict, iocs, sb),
        "splunk": _build_splunk(result_dict, iocs, sb),
        "wazuh_dql": _build_wazuh_dql(result_dict, iocs, sb),
        "m365_purge": _build_m365_purge(result_dict, iocs),
        "yara": _build_yara_rule(result_dict, iocs, sb, mitre),
        "yara_filename": f"{safe_stem}.yar",
        "sigma": _build_sigma_rule(result_dict, iocs, sb, mitre),
        "sigma_filename": f"{safe_stem}.sigma.yml",
        "wazuh_rule_xml": _build_wazuh_rule_xml(result_dict, iocs, sb, mitre),
        "wazuh_rule_filename": f"{safe_stem}.wazuh_rules.xml",
    }


def format_response_kit_text(kit: Dict[str, Any]) -> str:
    """Format the full Respond & Hunt kit for CLI stdout."""
    sections = [
        "=== CONTAINMENT CHECKLIST ===",
        "\n".join(f"  {i + 1}. {s}" for i, s in enumerate(kit.get("checklist") or [])),
        "\n=== CLIENT INCIDENT EMAIL ===\n" + (kit.get("client_email") or ""),
        "\n=== MICROSOFT SENTINEL / DEFENDER KQL ===\n" + (kit.get("kql") or ""),
        "\n=== SPLUNK SPL ===\n" + (kit.get("splunk") or ""),
        "\n=== WAZUH / OPENSEARCH DQL ===\n" + (kit.get("wazuh_dql") or ""),
    ]
    if kit.get("m365_purge"):
        sections.append("\n=== M365 / EXCHANGE ONLINE PURGE ===\n" + kit["m365_purge"])
    sections.extend([
        "\n=== YARA RULE ===\n" + (kit.get("yara") or ""),
        "\n=== SIGMA RULE (YAML) ===\n" + (kit.get("sigma") or ""),
        "\n=== WAZUH CUSTOM RULE (local_rules.xml) ===\n" + (kit.get("wazuh_rule_xml") or ""),
        "\n=== BLOCKLIST ===\n" + (kit.get("blocklist") or ""),
    ])
    return "\n".join(sections)
