"""Pure-Python static analyzers for binaries (PE/ELF) and entropy."""

from __future__ import annotations

import struct
from datetime import datetime, timezone
from typing import List

from ..config import category_weight, source_reliability
from ..models.signals import ArtifactBundle, Signal
from .utils import shannon_entropy

CAPABILITY_APIS = {
    "Process Injection": [b"VirtualAllocEx", b"WriteProcessMemory", b"CreateRemoteThread", b"NtUnmapViewOfSection", b"QueueUserAPC", b"SetThreadContext"],
    "Network / C2": [b"URLDownloadToFile", b"InternetOpen", b"InternetConnect", b"HttpSendRequest", b"WSAStartup", b"connect", b"WinHttpOpen"],
    "Execution": [b"WinExec", b"ShellExecute", b"CreateProcess", b"system", b"execve"],
    "Crypto / Ransomware": [b"CryptEncrypt", b"CryptAcquireContext", b"BCryptEncrypt", b"CryptGenKey"],
    "Persistence": [b"RegSetValueEx", b"CreateService", b"SetWindowsHookEx"],
    "Evasion / Anti-Debug": [b"IsDebuggerPresent", b"CheckRemoteDebuggerPresent", b"VirtualProtect", b"ptrace", b"GetProcAddress", b"LoadLibrary"],
}


def _detect_capabilities(data: bytes) -> dict[str, list[str]]:
    caps: dict[str, list[str]] = {}
    for cap, apis in CAPABILITY_APIS.items():
        hits = [a.decode("ascii") for a in apis if a in data]
        if hits:
            caps[cap] = hits
    return caps


def _optional_pefile_profile(data: bytes) -> dict[str, object]:
    """Use optional `pefile` library if installed for imphash & rich import counts."""
    try:
        import pefile  # type: ignore

        pe = pefile.PE(data=data, fast_load=False)
        out: dict[str, object] = {}
        try:
            out["imphash"] = pe.get_imphash()
        except Exception:
            pass
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            out["imported_dlls"] = [e.dll.decode("ascii", errors="ignore") for e in pe.DIRECTORY_ENTRY_IMPORT[:12]]
        pe.close()
        return out
    except Exception:
        return {}


def analyze_entropy(bundle: ArtifactBundle, data: bytes) -> None:
    if len(data) < 64:
        bundle.mark_no_data("entropy")
        return

    ent = shannon_entropy(data)
    bundle.metadata["shannon_entropy"] = round(ent, 3)

    if bundle.artifact_type in {"binary", "script"} and ent >= 7.2:
        bundle.add_signal(
            Signal(
                signal_id=f"{bundle.artifact_id[:12]}:high_entropy",
                category="static_analysis",
                source="entropy",
                title=f"High Shannon Entropy ({ent:.2f} / 8.0)",
                description="High randomness suggests packing, encryption, or compressed payloads.",
                severity=min(0.85, 0.45 + (ent - 7.2) * 0.5),
                weight=category_weight(bundle.artifact_type, "static_analysis"),
                reliability=source_reliability("entropy"),
                direction="malicious",
                evidence_ref="overall_entropy",
            )
        )
    elif bundle.artifact_type in {"binary", "script"} and ent >= 6.5:
        bundle.add_signal(
            Signal(
                signal_id=f"{bundle.artifact_id[:12]}:elevated_entropy",
                category="anomaly",
                source="entropy",
                title=f"Moderately Elevated Entropy ({ent:.2f} / 8.0)",
                description="Content is denser than typical unencoded code; may include embedded resources.",
                severity=0.35,
                weight=category_weight(bundle.artifact_type, "anomaly"),
                reliability=source_reliability("entropy"),
                direction="neutral",
                evidence_ref="overall_entropy",
            )
        )
    elif bundle.artifact_type in {"binary", "script"} and ent < 6.0:
        bundle.add_signal(
            Signal(
                signal_id=f"{bundle.artifact_id[:12]}:normal_entropy",
                category="static_analysis",
                source="entropy",
                title=f"Normal Shannon Entropy ({ent:.2f} / 8.0)",
                description="Entropy is consistent with standard unpacked code or readable text.",
                severity=0.45,
                weight=0.60,
                reliability=source_reliability("entropy"),
                direction="benign",
                evidence_ref="overall_entropy",
                metadata={"baseline_clean": True},
            )
        )
    bundle.mark_succeeded("entropy")


def analyze_pe(bundle: ArtifactBundle, data: bytes) -> None:
    """Minimal pure-Python PE32/PE32+ header & section analyzer."""
    if not data.startswith(b"MZ") or len(data) < 0x40:
        bundle.mark_no_data("pe_analysis")
        return
    try:
        pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
        if pe_offset + 24 > len(data) or data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
            bundle.mark_no_data("pe_analysis")
            return

        coff = pe_offset + 4
        _machine, num_sections, timestamp, _sym_ptr, _num_syms, opt_size, characteristics = struct.unpack_from(
            "<HHIIIHH", data, coff
        )
        bundle.metadata["pe_sections_count"] = num_sections
        bundle.metadata["pe_characteristics"] = hex(characteristics)
        if timestamp:
            try:
                ts_dt = datetime.fromtimestamp(timestamp, tz=timezone.utc)
                bundle.metadata["pe_compile_time"] = ts_dt.isoformat()
                if ts_dt.year < 2000 or ts_dt.year > datetime.now(timezone.utc).year + 1:
                    bundle.add_signal(
                        Signal(
                            signal_id=f"{bundle.artifact_id[:12]}:pe_timestamp_anomaly",
                            category="anomaly",
                            source="pe_analysis",
                            title="Anomalous PE Compile Timestamp",
                            description=f"Header timestamp ({ts_dt.year}) is outside normal range (possible timestomping).",
                            severity=0.45,
                            weight=category_weight("binary", "anomaly"),
                            reliability=source_reliability("pe_analysis"),
                            direction="malicious",
                            evidence_ref="pe:timestamp",
                        )
                    )
            except (OverflowError, OSError, ValueError):
                pass

        # Parse section table
        sec_offset = coff + 20 + opt_size
        high_ent_sections: List[str] = []
        packer_sections: List[str] = []
        section_rows: List[dict] = []
        for idx in range(min(num_sections, 32)):
            off = sec_offset + idx * 40
            if off + 40 > len(data):
                break
            raw_name = data[off : off + 8].rstrip(b"\x00").decode("ascii", errors="ignore")
            _vsize, _vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
            sec_data = data[raw_ptr : raw_ptr + raw_size] if raw_ptr and raw_size and raw_ptr + raw_size <= len(data) else b""
            sec_ent = shannon_entropy(sec_data) if sec_data else 0.0
            section_rows.append({"name": raw_name or f"sec_{idx}", "size": raw_size, "entropy": round(sec_ent, 2)})
            if sec_data and sec_ent >= 7.2:
                high_ent_sections.append(f"{raw_name}({sec_ent:.2f})")
            if any(p in raw_name.lower() for p in ("upx", "aspack", "themida", "mpress", "vmp", "enigma")):
                packer_sections.append(raw_name)

        if high_ent_sections:
            bundle.add_signal(
                Signal(
                    signal_id=f"{bundle.artifact_id[:12]}:pe_high_ent_sections",
                    category="static_analysis",
                    source="pe_analysis",
                    title="High Entropy PE Section(s)",
                    description=f"Sections with entropy >= 7.2: {', '.join(high_ent_sections)}.",
                    severity=0.65,
                    weight=category_weight("binary", "static_analysis"),
                    reliability=source_reliability("pe_analysis"),
                    direction="malicious",
                    evidence_ref=f"section:{high_ent_sections[0]}",
                )
            )
        if packer_sections:
            bundle.add_signal(
                Signal(
                    signal_id=f"{bundle.artifact_id[:12]}:pe_packer_section",
                    category="static_analysis",
                    source="pe_analysis",
                    title="Known Packer Section Name Detected",
                    description=f"Section name(s) suggest packing/obfuscation: {', '.join(packer_sections)}.",
                    severity=0.60,
                    weight=category_weight("binary", "static_analysis"),
                    reliability=source_reliability("pe_analysis"),
                    direction="malicious",
                    evidence_ref=f"section:{packer_sections[0]}",
                )
            )

        # Detect grouped capabilities in raw image (+ optional pefile details)
        caps = _detect_capabilities(data)
        found_apis = [api for apis in caps.values() for api in apis]
        if found_apis:
            bundle.metadata["suspicious_apis"] = found_apis
        pe_extra = _optional_pefile_profile(data)
        bundle.metadata["binary_profile"] = {
            "format": "PE",
            "compile_time": bundle.metadata.get("pe_compile_time"),
            "sections": section_rows[:12],
            "capabilities": caps,
            **pe_extra,
        }
        if len(found_apis) >= 3:
            bundle.add_signal(
                Signal(
                    signal_id=f"{bundle.artifact_id[:12]}:pe_suspicious_apis",
                    category="behavioral",
                    source="pe_analysis",
                    title=f"Suspicious Windows API Cluster ({', '.join(list(caps.keys())[:3])})",
                    description=f"Found {len(found_apis)} sensitive APIs across {len(caps)} capability group(s): {', '.join(found_apis[:8])}.",
                    severity=min(0.85, 0.45 + 0.08 * len(found_apis)),
                    weight=category_weight("binary", "behavioral"),
                    reliability=source_reliability("pe_analysis"),
                    direction="malicious",
                    evidence_ref="pe:imports",
                )
            )

        # Check PE security directory (Authenticode presence only — NOT cryptographic verification)
        if opt_size >= 144 and coff + 20 + 2 <= len(data):
            opt_magic = struct.unpack_from("<H", data, coff + 20)[0]
            sec_dir_off = coff + 20 + (144 if opt_magic == 0x20B else 128)
            if sec_dir_off + 8 <= len(data):
                cert_rva, cert_size = struct.unpack_from("<II", data, sec_dir_off)
                bundle.metadata["pe_has_signature_table"] = bool(cert_rva and cert_size)
                if not (cert_rva and cert_size):
                    bundle.add_signal(
                        Signal(
                            signal_id=f"{bundle.artifact_id[:12]}:pe_unsigned",
                            category="authentication",
                            source="pe_analysis",
                            title="Unsigned PE Executable",
                            description="No Authenticode security directory found in PE header.",
                            severity=0.35,
                            weight=category_weight("binary", "authentication"),
                            reliability=source_reliability("pe_analysis"),
                            direction="malicious",
                            evidence_ref="pe:security_directory",
                        )
                    )
        bundle.mark_succeeded("pe_analysis")
    except (struct.error, IndexError, ValueError) as exc:
        bundle.mark_failed("pe_analysis", str(exc))


def analyze_elf(bundle: ArtifactBundle, data: bytes) -> None:
    if not data.startswith(b"\x7fELF") or len(data) < 52:
        bundle.mark_no_data("elf_analysis")
        return
    try:
        ei_class = data[4]
        e_type = struct.unpack_from("<H", data, 16)[0]
        bundle.metadata["elf_class"] = "ELF64" if ei_class == 2 else "ELF32"
        bundle.metadata["elf_type"] = e_type
        caps = _detect_capabilities(data)
        bundle.metadata["binary_profile"] = {
            "format": bundle.metadata["elf_class"],
            "capabilities": caps,
        }
        found_apis = [s.decode("ascii") for s in (b"ptrace", b"mprotect", b"execve", b"/dev/tcp", b"socket", b"connect") if s in data]
        if len(found_apis) >= 4:
            bundle.add_signal(
                Signal(
                    signal_id=f"{bundle.artifact_id[:12]}:elf_suspicious_syms",
                    category="behavioral",
                    source="elf_analysis",
                    title="ELF Networking / Process Manipulation Strings",
                    description=f"Found multiple sensitive symbols/strings: {', '.join(found_apis)}.",
                    severity=0.45,
                    weight=category_weight("binary", "behavioral"),
                    reliability=source_reliability("elf_analysis"),
                    direction="malicious",
                    evidence_ref="elf:strings",
                )
            )
        bundle.mark_succeeded("elf_analysis")
    except (struct.error, IndexError) as exc:
        bundle.mark_failed("elf_analysis", str(exc))
