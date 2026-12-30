"""Chain-of-custody Evidence Bundle ZIP exporter for single scans and Incident Cases."""

from __future__ import annotations

import datetime
import hashlib
import io
import json
import re
import zipfile
from typing import Any, Dict, List, Tuple

from .enrichment import collect_iocs, format_iocs_csv, format_iocs_defanged_text, format_iocs_stix
from .reporters import to_case_brief_html, to_html, to_markdown
from .response_kit import build_response_kit, format_response_kit_text
from .sandbox import get_pcap_path


def _safe_slug(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", str(name or "artifact"))[:48] or "artifact"


def _add_file(zf: zipfile.ZipFile, manifest: List[Tuple[str, int, str]], arcname: str, data: bytes) -> None:
    zf.writestr(arcname, data)
    manifest.append((arcname, len(data), hashlib.sha256(data).hexdigest()))


def _render_manifest(title: str, entries: List[Tuple[str, int, str]]) -> bytes:
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    lines = [
        f"triagetool Evidence Bundle Manifest",
        f"Title:        {title}",
        f"GeneratedUTC: {now}",
        f"Files:        {len(entries)}",
        "-" * 78,
        f"{'SHA-256':<64}  {'BYTES':>8}  PATH",
    ]
    for path, size, sha in entries:
        lines.append(f"{sha}  {size:8d}  {path}")
    return ("\n".join(lines) + "\n").encode("utf-8")


def _bundle_single_report(
    zf: zipfile.ZipFile,
    manifest: List[Tuple[str, int, str]],
    rd: Dict[str, Any],
    prefix: str = "",
) -> None:
    p = f"{prefix.rstrip('/')}/" if prefix else ""
    name = str(rd.get("display_name") or "artifact")
    iocs = collect_iocs(rd)
    kit = build_response_kit(rd)

    _add_file(zf, manifest, f"{p}report.html", to_html(rd).encode("utf-8"))
    _add_file(zf, manifest, f"{p}report.md", to_markdown(rd).encode("utf-8"))
    _add_file(zf, manifest, f"{p}report.json", json.dumps(rd, indent=2).encode("utf-8"))
    _add_file(zf, manifest, f"{p}iocs_defanged.txt", format_iocs_defanged_text(iocs).encode("utf-8"))
    _add_file(zf, manifest, f"{p}iocs.csv", format_iocs_csv(iocs).encode("utf-8"))
    _add_file(zf, manifest, f"{p}iocs.stix.json", format_iocs_stix(iocs, name=name).encode("utf-8"))
    _add_file(zf, manifest, f"{p}response_kit.txt", format_response_kit_text(kit).encode("utf-8"))
    _add_file(zf, manifest, f"{p}{kit['yara_filename']}", (kit["yara"] + "\n").encode("utf-8"))
    _add_file(zf, manifest, f"{p}{kit['sigma_filename']}", (kit["sigma"] + "\n").encode("utf-8"))

    # Attach captured PCAP if present on disk
    sb = (rd.get("metadata") or {}).get("sandbox_report") or {}
    pcap = sb.get("pcap") if isinstance(sb, dict) else None
    if isinstance(pcap, dict) and pcap.get("id"):
        pp = get_pcap_path(str(pcap["id"]))
        if pp and pp.is_file():
            pfname = _safe_slug(pcap.get("filename") or f"{pcap['id']}.pcap")
            _add_file(zf, manifest, f"{p}pcap/{pfname}", pp.read_bytes())


def build_scan_evidence_zip(rd: Dict[str, Any]) -> Tuple[bytes, str]:
    """Package a single scan's full reports, IOCs, YARA/Sigma, PCAP, and SHA-256 MANIFEST.txt."""
    buf = io.BytesIO()
    manifest: List[Tuple[str, int, str]] = []
    name = str(rd.get("display_name") or "artifact")
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        _bundle_single_report(zf, manifest, rd, prefix="")
        zf.writestr("MANIFEST.txt", _render_manifest(f"Scan: {name}", manifest))
    return buf.getvalue(), f"{_safe_slug(name)}_evidence.zip"


def build_case_evidence_zip(case: Dict[str, Any]) -> Tuple[bytes, str]:
    """Package an entire Incident Case (brief + raw SIEM evidence + linked scan reports, rules, PCAPs & MANIFEST.txt)."""
    buf = io.BytesIO()
    manifest: List[Tuple[str, int, str]] = []
    title = str(case.get("title") or f"case_{case.get('id', '0')}")
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        _add_file(zf, manifest, "case_brief.html", to_case_brief_html(case).encode("utf-8"))

        # Export unmodified raw SIEM alert payloads under raw_evidence/ (separate from scored artifacts/)
        events_meta: List[Dict[str, Any]] = []
        for idx, ev in enumerate(case.get("events") or [], 1):
            rule_slug = _safe_slug(str(ev.get("rule_id") or "event"))
            ev_path = f"raw_evidence/{idx:02d}_rule{rule_slug}_event{ev.get('id', idx)}.json"
            raw_str = str(ev.get("raw_json") or "{}")
            try:
                raw_bytes = json.dumps(json.loads(raw_str), indent=2).encode("utf-8")
            except json.JSONDecodeError:
                raw_bytes = raw_str.encode("utf-8", errors="replace")
            _add_file(zf, manifest, ev_path, raw_bytes)
            ev_summary = {k: v for k, v in ev.items() if k != "raw_json"}
            ev_summary["raw_evidence_file"] = ev_path
            events_meta.append(ev_summary)

        case_meta = {k: v for k, v in case.items() if k not in {"scans", "events"}}
        case_meta["scan_count"] = len(case.get("scans") or [])
        case_meta["events"] = events_meta
        _add_file(zf, manifest, "case_metadata.json", json.dumps(case_meta, indent=2).encode("utf-8"))
        for idx, sc in enumerate(case.get("scans") or [], 1):
            rep = sc.get("report") or {}
            if not rep:
                continue
            folder = f"artifacts/{idx:02d}_{_safe_slug(sc.get('display_name') or 'scan')}"
            _bundle_single_report(zf, manifest, rep, prefix=folder)
        zf.writestr("MANIFEST.txt", _render_manifest(f"Case #{case.get('id')}: {title}", manifest))
    return buf.getvalue(), f"case_{case.get('id', '0')}_{_safe_slug(title)}_evidence.zip"
