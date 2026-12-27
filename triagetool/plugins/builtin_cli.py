"""Built-in CLI tool plugins for deep artifact inspection.

All plugins auto-detect whether their underlying free CLI tool is installed and
fail gracefully if missing or timed out.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

from ..config import category_weight, source_reliability
from ..models.signals import Signal
from .base import PluginContext, ToolPlugin


class FileMagicPlugin(ToolPlugin):
    name = "plugin_file"
    description = "Deep libmagic file type identification via `file`"
    binary = "file"
    artifact_types = {"binary", "script", "document", "archive", "email", "unknown"}
    install_hint = "apt install file"

    def run(self, ctx: PluginContext) -> None:
        if not ctx.data:
            ctx.bundle.mark_no_data(self.name)
            return
        with self.with_tempfile(ctx.data, Path(ctx.filename).suffix or ".bin") as tmp:
            proc = self.run_cmd(["file", "-b", tmp.name])
            desc = (proc.stdout or "").strip()
            if not desc:
                ctx.bundle.mark_no_data(self.name)
                return
            ctx.bundle.metadata["file_magic"] = desc[:240]
            low = desc.lower()
            ext = Path(ctx.filename).suffix.lower()
            # Flag disguised executable/script types
            is_exec = any(k in low for k in ("pe32", "elf ", "mach-o", "ms-dos executable", "executable"))
            benign_ext = ext in {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".jpeg", ".png", ".gif", ".txt", ".csv"}
            if is_exec and benign_ext:
                ctx.bundle.add_signal(
                    Signal(
                        signal_id=f"{ctx.bundle.artifact_id[:12]}:file_masquerade",
                        category="anomaly",
                        source="plugin_file",
                        title=f"Masquerading Executable Detected by `file`",
                        description=f"Filename '{ctx.filename}' claims {ext}, but libmagic reports: {desc[:120]}",
                        severity=0.88,
                        weight=category_weight(ctx.bundle.artifact_type, "anomaly"),
                        reliability=0.90,
                        direction="malicious",
                        evidence_ref="plugin:file",
                    )
                )
            elif any(k in low for k in ("ascii text", "utf-8 unicode text", "json text", "csv", "png image", "jpeg image")) and not is_exec:
                ctx.bundle.add_signal(
                    Signal(
                        signal_id=f"{ctx.bundle.artifact_id[:12]}:file_type_consistent",
                        category="static_analysis",
                        source="plugin_file",
                        title="File Content Consistent with Benign Format",
                        description=f"libmagic reports: {desc[:120]}",
                        severity=0.35,
                        weight=0.55,
                        reliability=0.80,
                        direction="benign",
                        evidence_ref="plugin:file",
                        metadata={"baseline_clean": True},
                    )
                )
            ctx.bundle.mark_succeeded(self.name)


class ReadelfPlugin(ToolPlugin):
    name = "plugin_readelf"
    description = "Deep ELF header, segment, RWX, and dynamic library inspection via `readelf`"
    binary = "readelf"
    artifact_types = {"binary"}
    install_hint = "apt install binutils"

    def run(self, ctx: PluginContext) -> None:
        if not ctx.data.startswith(b"\x7fELF"):
            ctx.bundle.mark_no_data(self.name)
            return
        with self.with_tempfile(ctx.data, ".elf") as tmp:
            proc_l = self.run_cmd(["readelf", "-lW", tmp.name])
            proc_d = self.run_cmd(["readelf", "-d", tmp.name])
            proc_s = self.run_cmd(["readelf", "-SW", tmp.name])

            # Check for RWX (RWE) loadable segments (common in packers/shellcode loaders)
            rwx_hits = re.findall(r"\bLOAD\b.*\bRWE\b", proc_l.stdout or "")
            if rwx_hits:
                ctx.bundle.add_signal(
                    Signal(
                        signal_id=f"{ctx.bundle.artifact_id[:12]}:elf_rwx",
                        category="behavioral",
                        source="plugin_readelf",
                        title="ELF Executable Contains RWX Segment(s)",
                        description=f"Detected {len(rwx_hits)} writable+executable LOAD segment(s) (common in packers/loaders).",
                        severity=0.78,
                        weight=category_weight("binary", "behavioral"),
                        reliability=0.88,
                        direction="malicious",
                        evidence_ref="plugin:readelf:-l",
                    )
                )

            # Check UPX / packer section names
            sec_out = (proc_s.stdout or "").lower()
            packer_hits = [p for p in ("upx", "aspack", "mpress", "vmp") if p in sec_out]
            if packer_hits:
                ctx.bundle.add_signal(
                    Signal(
                        signal_id=f"{ctx.bundle.artifact_id[:12]}:elf_packer",
                        category="static_analysis",
                        source="plugin_readelf",
                        title=f"Packed ELF Section Detected ({', '.join(packer_hits)})",
                        description="Packer section names found in ELF section table.",
                        severity=0.70,
                        weight=category_weight("binary", "static_analysis"),
                        reliability=0.85,
                        direction="malicious",
                        evidence_ref="plugin:readelf:-S",
                    )
                )

            needed = re.findall(r"Shared library:\s*\[([^\]]+)\]", proc_d.stdout or "")
            if needed:
                ctx.bundle.metadata["elf_needed_libs"] = needed[:20]

            if not rwx_hits and not packer_hits and needed:
                ctx.bundle.add_signal(
                    Signal(
                        signal_id=f"{ctx.bundle.artifact_id[:12]}:elf_clean_layout",
                        category="static_analysis",
                        source="plugin_readelf",
                        title="Standard ELF Segment Layout (No RWX/Packer)",
                        description=f"Clean dynamic ELF linking {len(needed)} shared library/libraries.",
                        severity=0.45,
                        weight=0.65,
                        reliability=0.82,
                        direction="benign",
                        evidence_ref="plugin:readelf",
                        metadata={"baseline_clean": True},
                    )
                )
            ctx.bundle.mark_succeeded(self.name)


class ObjdumpPlugin(ToolPlugin):
    name = "plugin_objdump"
    description = "Inspect PE/ELF sections and headers via `objdump`"
    binary = "objdump"
    artifact_types = {"binary"}
    install_hint = "apt install binutils"

    def run(self, ctx: PluginContext) -> None:
        if not (ctx.data.startswith(b"MZ") or ctx.data.startswith(b"\x7fELF")):
            ctx.bundle.mark_no_data(self.name)
            return
        with self.with_tempfile(ctx.data, ".bin") as tmp:
            proc = self.run_cmd(["objdump", "-h", tmp.name])
            out = proc.stdout or ""
            if proc.returncode != 0 or not out:
                ctx.bundle.mark_no_data(self.name)
                return
            sections = re.findall(r"^\s*\d+\s+(\S+)\s+[0-9a-fA-F]+", out, re.MULTILINE)
            ctx.bundle.metadata["objdump_sections"] = sections[:25]
            susp = [s for s in sections if any(p in s.lower() for p in ("upx", "themida", "aspack", ".vmp", "enigma"))]
            if susp:
                ctx.bundle.add_signal(
                    Signal(
                        signal_id=f"{ctx.bundle.artifact_id[:12]}:objdump_packer",
                        category="static_analysis",
                        source="plugin_objdump",
                        title=f"Suspicious Section(s) via objdump: {', '.join(susp)}",
                        description="Binary contains section names commonly associated with packers/protectors.",
                        severity=0.68,
                        weight=category_weight("binary", "static_analysis"),
                        reliability=0.84,
                        direction="malicious",
                        evidence_ref="plugin:objdump:-h",
                    )
                )
            ctx.bundle.mark_succeeded(self.name)


class PdfInfoPlugin(ToolPlugin):
    name = "plugin_pdfinfo"
    description = "Inspect PDF metadata, encryption, and JavaScript flags via `pdfinfo`"
    binary = "pdfinfo"
    artifact_types = {"document"}
    install_hint = "apt install poppler-utils"

    def run(self, ctx: PluginContext) -> None:
        if not ctx.data.startswith(b"%PDF-"):
            ctx.bundle.mark_no_data(self.name)
            return
        with self.with_tempfile(ctx.data, ".pdf") as tmp:
            proc = self.run_cmd(["pdfinfo", tmp.name])
            out = proc.stdout or ""
            if not out:
                ctx.bundle.mark_no_data(self.name)
                return
            info = {}
            for line in out.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    info[k.strip().lower()] = v.strip()
            ctx.bundle.metadata["pdf_info"] = {
                k: info[k] for k in ("title", "author", "creator", "producer", "pages", "encrypted", "javascript") if k in info
            }
            if info.get("javascript", "").lower().startswith("yes"):
                ctx.bundle.add_signal(
                    Signal(
                        signal_id=f"{ctx.bundle.artifact_id[:12]}:pdfinfo_js",
                        category="behavioral",
                        source="plugin_pdfinfo",
                        title="PDF Contains Embedded JavaScript (pdfinfo)",
                        description="pdfinfo explicitly reports JavaScript: yes.",
                        severity=0.80,
                        weight=category_weight("document", "behavioral"),
                        reliability=0.90,
                        direction="malicious",
                        evidence_ref="plugin:pdfinfo",
                    )
                )
            if info.get("encrypted", "").lower().startswith("yes"):
                ctx.bundle.add_signal(
                    Signal(
                        signal_id=f"{ctx.bundle.artifact_id[:12]}:pdfinfo_enc",
                        category="anomaly",
                        source="plugin_pdfinfo",
                        title="Encrypted PDF Document",
                        description="Document is encrypted, which can obscure embedded payloads.",
                        severity=0.45,
                        weight=category_weight("document", "anomaly"),
                        reliability=0.82,
                        direction="malicious",
                        evidence_ref="plugin:pdfinfo",
                    )
                )
            elif info.get("pages") and not info.get("javascript", "").lower().startswith("yes"):
                ctx.bundle.add_signal(
                    Signal(
                        signal_id=f"{ctx.bundle.artifact_id[:12]}:pdfinfo_clean",
                        category="static_analysis",
                        source="plugin_pdfinfo",
                        title="Valid PDF Metadata (No JavaScript / Unencrypted)",
                        description=f"Parsed {info.get('pages')} page(s) cleanly with pdfinfo.",
                        severity=0.50,
                        weight=0.70,
                        reliability=0.85,
                        direction="benign",
                        evidence_ref="plugin:pdfinfo",
                        metadata={"baseline_clean": True},
                    )
                )
            ctx.bundle.mark_succeeded(self.name)


class PdfToTextPlugin(ToolPlugin):
    name = "plugin_pdftotext"
    description = "Extract visible PDF text via `pdftotext` for phishing/IOC scanning"
    binary = "pdftotext"
    artifact_types = {"document"}
    install_hint = "apt install poppler-utils"

    def run(self, ctx: PluginContext) -> None:
        if not ctx.data.startswith(b"%PDF-"):
            ctx.bundle.mark_no_data(self.name)
            return
        with self.with_tempfile(ctx.data, ".pdf") as tmp:
            proc = self.run_cmd(["pdftotext", "-q", tmp.name, "-"])
            text = (proc.stdout or "").strip()
            if not text:
                ctx.bundle.mark_no_data(self.name)
                return
            ctx.extracted_text = (ctx.extracted_text + "\n" + text).strip()
            ctx.bundle.metadata["pdf_text_chars"] = len(text)
            ctx.bundle.mark_succeeded(self.name)


class ClamScanPlugin(ToolPlugin):
    name = "plugin_clamscan"
    description = "Antivirus signature scan via `clamdscan` (or `clamscan` in deep mode)"
    binary = "clamscan"
    artifact_types = {"binary", "script", "document", "archive", "email", "unknown"}
    install_hint = "apt install clamav clamav-freshclam"
    timeout_seconds = 30

    def run(self, ctx: PluginContext) -> None:
        # Cold `clamscan` reloads the full AV database from disk (~10-15s per file);
        # restrict it to deep investigation mode unless the fast `clamdscan` daemon is available.
        use_daemon = False
        if shutil.which("clamdscan"):
            ping = subprocess.run(["clamdscan", "--ping", "1"], capture_output=True, text=True, timeout=2, check=False)
            use_daemon = ping.returncode == 0
        if not use_daemon and ctx.cfg.mode != "deep":
            ctx.bundle.mark_no_data(self.name)
            return

        cmd_base = ["clamdscan", "--no-summary", "--infected"] if use_daemon else ["clamscan", "--no-summary", "--infected"]
        with self.with_tempfile(ctx.data, Path(ctx.filename).suffix or ".bin") as tmp:
            proc = self.run_cmd([*cmd_base, tmp.name])
            out = (proc.stdout or "").strip()
            if proc.returncode == 1 and "FOUND" in out:
                hit_line = next((ln for ln in out.splitlines() if "FOUND" in ln), out.splitlines()[0])
                sig_name = hit_line.split(":", 1)[-1].replace("FOUND", "").strip()
                ctx.bundle.add_signal(
                    Signal(
                        signal_id=f"{ctx.bundle.artifact_id[:12]}:clamav_hit",
                        category="reputation",
                        source="yara_rule",
                        title=f"ClamAV Malware Detection: {sig_name}",
                        description=f"ClamAV flagged artifact with signature '{sig_name}'.",
                        severity=0.95,
                        weight=category_weight(ctx.bundle.artifact_type, "reputation"),
                        reliability=0.95,
                        direction="malicious",
                        evidence_ref=f"clamav:{sig_name}",
                    )
                )
                ctx.bundle.mark_succeeded(self.name)
            elif proc.returncode == 0:
                ctx.bundle.add_signal(
                    Signal(
                        signal_id=f"{ctx.bundle.artifact_id[:12]}:clamav_clean",
                        category="reputation",
                        source="plugin_clamscan",
                        title="ClamAV Clean (No Signatures Matched)",
                        description="Local ClamAV scan returned clean.",
                        severity=0.65,
                        weight=0.80,
                        reliability=0.90,
                        direction="benign",
                        evidence_ref="plugin:clamscan",
                        metadata={"baseline_clean": True},
                    )
                )
                ctx.bundle.mark_succeeded(self.name)
            else:
                ctx.bundle.mark_failed(self.name, f"exit {proc.returncode}")


class ExifToolPlugin(ToolPlugin):
    name = "plugin_exiftool"
    description = "Deep metadata inspection via `exiftool`"
    binary = "exiftool"
    artifact_types = {"document", "binary", "archive", "unknown"}
    install_hint = "apt install libimage-exiftool-perl"

    def run(self, ctx: PluginContext) -> None:
        with self.with_tempfile(ctx.data, Path(ctx.filename).suffix or ".bin") as tmp:
            proc = self.run_cmd(["exiftool", "-j", tmp.name])
            if proc.returncode != 0 or not proc.stdout:
                ctx.bundle.mark_no_data(self.name)
                return
            arr = json.loads(proc.stdout)
            meta = arr[0] if isinstance(arr, list) and arr else {}
            interesting = {k: meta[k] for k in ("FileType", "MIMEType", "Author", "Creator", "Producer", "CompanyName", "OriginalFilename", "Warning") if k in meta}
            if interesting:
                ctx.bundle.metadata["exiftool"] = interesting
            if "Warning" in meta:
                ctx.bundle.add_signal(
                    Signal(
                        signal_id=f"{ctx.bundle.artifact_id[:12]}:exif_warning",
                        category="anomaly",
                        source="plugin_exiftool",
                        title="Metadata Warning (exiftool)",
                        description=str(meta["Warning"])[:200],
                        severity=0.45,
                        weight=category_weight(ctx.bundle.artifact_type, "anomaly"),
                        reliability=0.78,
                        direction="malicious",
                        evidence_ref="plugin:exiftool",
                    )
                )
            ctx.bundle.mark_succeeded(self.name)


class DigPlugin(ToolPlugin):
    name = "plugin_dig"
    description = "DNS A/MX/TXT/DMARC lookup via `dig` (requires --online)"
    binary = "dig"
    artifact_types = {"domain", "url"}
    requires_online = True
    install_hint = "apt install dnsutils"

    def run(self, ctx: PluginContext) -> None:
        from ..analyzers.utils import registrable_domain

        host = registrable_domain(str(ctx.bundle.metadata.get("hostname") or ctx.indicator))
        if not host:
            ctx.bundle.mark_no_data(self.name)
            return
        proc_a = self.run_cmd(["dig", "+short", "+time=2", "+tries=1", host, "A"], timeout=4)
        proc_txt = self.run_cmd(["dig", "+short", "+time=2", "+tries=1", host, "TXT"], timeout=4)
        a_recs = [ln.strip() for ln in (proc_a.stdout or "").splitlines() if ln.strip()]
        txt_recs = [ln.strip() for ln in (proc_txt.stdout or "").splitlines() if ln.strip()]
        ctx.bundle.metadata["dns_a"] = a_recs[:10]
        ctx.bundle.metadata["dns_txt_count"] = len(txt_recs)
        has_spf = any("v=spf1" in t.lower() for t in txt_recs)
        if has_spf:
            ctx.bundle.add_signal(
                Signal(
                    signal_id=f"{ctx.bundle.artifact_id[:12]}:dig_spf",
                    category="authentication",
                    source="plugin_dig",
                    title="Domain Publishes SPF Record",
                    description="DNS TXT contains a valid v=spf1 policy.",
                    severity=0.35,
                    weight=0.55,
                    reliability=source_reliability("email_auth"),
                    direction="benign",
                    evidence_ref=f"dns:{host}:TXT",
                )
            )
        if not a_recs:
            ctx.bundle.add_signal(
                Signal(
                    signal_id=f"{ctx.bundle.artifact_id[:12]}:dig_no_a",
                    category="anomaly",
                    source="plugin_dig",
                    title="Domain Has No DNS A Record",
                    description="Domain did not resolve to an IPv4 address.",
                    severity=0.30,
                    weight=0.50,
                    reliability=0.70,
                    direction="neutral",
                    evidence_ref=f"dns:{host}:A",
                )
            )
        ctx.bundle.mark_succeeded(self.name)


class SevenZipPlugin(ToolPlugin):
    name = "plugin_7z"
    description = "List contents of 7z/RAR/ISO archives via `7z`"
    binary = "7z"
    artifact_types = {"archive"}
    install_hint = "apt install p7zip-full"

    def run(self, ctx: PluginContext) -> None:
        ext = Path(ctx.filename).suffix.lower()
        if ext not in {".7z", ".rar", ".iso", ".cab", ".arj"} and not ctx.data.startswith((b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07")):
            ctx.bundle.mark_no_data(self.name)
            return
        with self.with_tempfile(ctx.data, ext or ".7z") as tmp:
            proc = self.run_cmd(["7z", "l", "-slt", tmp.name])
            out = proc.stdout or ""
            if proc.returncode != 0 or not out:
                ctx.bundle.mark_no_data(self.name)
                return
            paths = re.findall(r"^Path = (.+)$", out, re.MULTILINE)[1:]  # skip archive itself
            encrypted = bool(re.search(r"^Encrypted = \+", out, re.MULTILINE))
            ctx.bundle.metadata["7z_members"] = paths[:30]
            if encrypted:
                ctx.bundle.add_signal(
                    Signal(
                        signal_id=f"{ctx.bundle.artifact_id[:12]}:7z_encrypted",
                        category="anomaly",
                        source="plugin_7z",
                        title="Encrypted Archive Detected (7z)",
                        description="Archive entries are password-protected and cannot be inspected.",
                        severity=0.60,
                        weight=category_weight("archive", "anomaly"),
                        reliability=0.85,
                        direction="malicious",
                        evidence_ref="plugin:7z",
                    )
                )
            danger = [p for p in paths if Path(p).suffix.lower() in {".exe", ".dll", ".scr", ".js", ".vbs", ".ps1", ".hta", ".bat"}]
            if danger:
                ctx.bundle.add_signal(
                    Signal(
                        signal_id=f"{ctx.bundle.artifact_id[:12]}:7z_exec_members",
                        category="behavioral",
                        source="plugin_7z",
                        title=f"Archive Contains Executable/Script ({len(danger)})",
                        description=f"Flagged members: {', '.join(Path(p).name for p in danger[:5])}.",
                        severity=0.68,
                        weight=category_weight("archive", "behavioral"),
                        reliability=0.84,
                        direction="malicious",
                        evidence_ref="plugin:7z",
                    )
                )
            ctx.bundle.mark_succeeded(self.name)


class WhoisPlugin(ToolPlugin):
    name = "plugin_whois"
    description = "Domain age check via `whois` fallback when RDAP misses (requires --online)"
    binary = "whois"
    artifact_types = {"domain", "url"}
    requires_online = True
    install_hint = "apt install whois"

    def run(self, ctx: PluginContext) -> None:
        if "domain_age_days" in ctx.bundle.metadata:
            ctx.bundle.mark_no_data(self.name)
            return
        from ..analyzers.utils import registrable_domain

        host = registrable_domain(str(ctx.bundle.metadata.get("hostname") or ctx.indicator))
        if not host:
            ctx.bundle.mark_no_data(self.name)
            return
        proc = self.run_cmd(["whois", host], timeout=5)
        out = proc.stdout or ""
        m = re.search(r"(?i)(?:Creation Date|Created On|Registration Time):\s*(\d{4}-\d{2}-\d{2})", out)
        if not m:
            ctx.bundle.mark_no_data(self.name)
            return
        from datetime import datetime, timezone

        try:
            dt = datetime.strptime(m.group(1), "%Y-%m-%d").replace(tzinfo=timezone.utc)
            age_days = (datetime.now(timezone.utc) - dt).days
            ctx.bundle.metadata["domain_age_days"] = age_days
            if age_days < 30:
                ctx.bundle.add_signal(
                    Signal(
                        signal_id=f"{ctx.bundle.artifact_id[:12]}:whois_new_domain",
                        category="anomaly",
                        source="domain_age",
                        title=f"Newly Registered Domain ({age_days} days old, whois)",
                        description=f"WHOIS creation date: {m.group(1)}.",
                        severity=0.68,
                        weight=category_weight(ctx.bundle.artifact_type, "anomaly"),
                        reliability=source_reliability("domain_age"),
                        direction="malicious",
                        evidence_ref=f"whois:{host}",
                    )
                )
            ctx.bundle.mark_succeeded(self.name)
        except ValueError:
            ctx.bundle.mark_no_data(self.name)


BUILTIN_PLUGINS = [
    FileMagicPlugin,
    ReadelfPlugin,
    ObjdumpPlugin,
    PdfInfoPlugin,
    PdfToTextPlugin,
    ClamScanPlugin,
    ExifToolPlugin,
    DigPlugin,
    WhoisPlugin,
    SevenZipPlugin,
]
