"""Offline forensics engine: multi-layer auto-deobfuscator, categorized binary strings, and MinHash similarity."""

from __future__ import annotations

import base64
import gzip
import re
import urllib.parse
import zlib
from typing import Any, Dict, List, Optional, Tuple

from ..config import category_weight
from ..models.signals import ArtifactBundle, Signal

# ---- Multi-layer Deobfuscator ----
PS_ENC_RE = re.compile(r"(?i)(?:-e(?:nc|ncodedcommand)?)\s+['\"]?([A-Za-z0-9+/=]{24,})['\"]?")
GZIP_B64_RE = re.compile(r"\b(H4sI[A-Za-z0-9+/=]{20,})\b")
B64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{36,}={0,2})(?![A-Za-z0-9+/])")
FROMCHARCODE_RE = re.compile(r"String\.fromCharCode\(\s*([0-9,\s]{10,4000})\s*\)", re.IGNORECASE)
HEX_ESC_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}")
PCT_ESC_RE = re.compile(r"(?:%[0-9a-fA-F]{2}){10,}")
XOR_ANCHOR_RE = re.compile(r"(?i)(?:https?://|powershell|cmd\.exe|/bin/sh|wscript|createobject|eval\(|invoke-expression)")


def _printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    good = sum(1 for ch in text if 32 <= ord(ch) <= 126 or ch in "\r\n\t")
    return good / len(text)


def _try_xor_bruteforce(raw: bytes) -> Optional[Tuple[int, str]]:
    """Try single-byte XOR keys 1..255; accept only high-printable ASCII containing a real code/URL anchor."""
    if not (24 <= len(raw) <= 4096):
        return None
    for key in range(1, 256):
        dec = bytes(b ^ key for b in raw)
        try:
            txt = dec.decode("ascii")
        except UnicodeDecodeError:
            continue
        if _printable_ratio(txt) >= 0.92 and XOR_ANCHOR_RE.search(txt):
            return key, txt
    return None


def deobfuscate_layers(text: str, *, max_layers: int = 5) -> List[Dict[str, str]]:
    """Recursively unwrap obfuscation layers (PowerShell -enc, gzip+b64, b64, fromCharCode, hex, URL, XOR)."""
    layers: List[Dict[str, str]] = []
    seen_outputs: set[str] = {text.strip()[:500]}
    frontier = text[:200_000]

    for depth in range(1, max_layers + 1):
        found_next: List[Tuple[str, str]] = []

        # 1. PowerShell -EncodedCommand (UTF-16LE Base64)
        for m in PS_ENC_RE.finditer(frontier):
            blob = m.group(1)
            try:
                raw = base64.b64decode(blob + "=" * ((4 - len(blob) % 4) % 4))
                dec = raw.decode("utf-16le", errors="ignore").strip("\x00 \r\n")
                if len(dec) >= 8 and _printable_ratio(dec) >= 0.85:
                    found_next.append(("powershell_encoded_command", dec))
            except Exception:
                pass

        # 2. Gzip + Base64 (H4sI...)
        for m in GZIP_B64_RE.finditer(frontier):
            blob = m.group(1)
            try:
                raw = base64.b64decode(blob + "=" * ((4 - len(blob) % 4) % 4))
                # Cap decompressed output at 256 KB to avoid gzip bombs
                dec_bytes = gzip.decompress(raw)[:262_144]
                dec = dec_bytes.decode("utf-8", errors="replace").strip()
                if len(dec) >= 8 and _printable_ratio(dec) >= 0.80:
                    found_next.append(("gzip_base64", dec))
            except Exception:
                pass

        # 3. JS String.fromCharCode(...)
        for m in FROMCHARCODE_RE.finditer(frontier):
            try:
                nums = [int(x.strip()) for x in m.group(1).split(",") if x.strip().isdigit()]
                dec = "".join(chr(n) for n in nums if 9 <= n <= 126)
                if len(dec) >= 6:
                    found_next.append(("js_fromCharCode", dec))
            except Exception:
                pass

        # 4. Hex escapes (\x41\x42...)
        for m in HEX_ESC_RE.finditer(frontier):
            try:
                raw = bytes.fromhex(m.group(0).replace("\\x", ""))
                dec = raw.decode("utf-8", errors="ignore")
                if len(dec) >= 6 and _printable_ratio(dec) >= 0.85:
                    found_next.append(("hex_escape", dec))
                else:
                    xr = _try_xor_bruteforce(raw)
                    if xr:
                        found_next.append((f"hex_xor_0x{xr[0]:02x}", xr[1]))
            except Exception:
                pass

        # 5. URL percent-encoding
        for m in PCT_ESC_RE.finditer(frontier):
            dec = urllib.parse.unquote(m.group(0))
            if dec != m.group(0) and len(dec) >= 8 and _printable_ratio(dec) >= 0.85:
                found_next.append(("url_percent_decode", dec))

        # 6. Generic Base64 (UTF-8, UTF-16LE, or single-byte XOR)
        for m in list(B64_BLOB_RE.finditer(frontier))[:8]:
            blob = m.group(1)
            if blob.startswith("H4sI"):
                continue
            try:
                raw = base64.b64decode(blob + "=" * ((4 - len(blob) % 4) % 4), validate=False)
                if len(raw) < 12:
                    continue
                dec_u8 = raw.decode("utf-8", errors="ignore")
                if len(dec_u8) >= 12 and _printable_ratio(dec_u8) >= 0.88 and XOR_ANCHOR_RE.search(dec_u8):
                    found_next.append(("base64_utf8", dec_u8))
                    continue
                xr = _try_xor_bruteforce(raw)
                if xr:
                    found_next.append((f"base64_xor_0x{xr[0]:02x}", xr[1]))
                    continue
                if len(dec_u8) >= 12 and _printable_ratio(dec_u8) >= 0.88:
                    found_next.append(("base64_utf8", dec_u8))
                    continue
                dec_u16 = raw.decode("utf-16le", errors="ignore").strip("\x00")
                if len(dec_u16) >= 10 and _printable_ratio(dec_u16) >= 0.88:
                    found_next.append(("base64_utf16le", dec_u16))
                    continue
            except Exception:
                pass

        next_chunks: List[str] = []
        for method, decoded in found_next:
            sig = decoded.strip()[:500]
            if sig in seen_outputs:
                continue
            seen_outputs.add(sig)
            layers.append({
                "layer": str(depth),
                "method": method,
                "preview": decoded[:2000],
            })
            next_chunks.append(decoded)
            if len(layers) >= 10:
                break

        if not next_chunks or len(layers) >= 10:
            break
        frontier = "\n".join(next_chunks)[:200_000]

    return layers


# ---- Categorized Binary Strings Extractor ----
_ASCII_STR_RE = re.compile(rb"[\x20-\x7e]{5,200}")
_UTF16_STR_RE = re.compile(rb"(?<![\x20-\x7e])(?:[\x20-\x7e]\x00){5,120}")

_CAT_PATTERNS: Dict[str, re.Pattern[str]] = {
    "urls_and_ips": re.compile(r"(?i)(?:https?://[^\s'\"<>]{4,180}|\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b)"),
    "registry_keys": re.compile(r"(?i)(?:HKEY_[A-Z_]+\\[^\s'\"]+|(?:HKLM|HKCU|HKCR)\\[^\s'\"]+|Software\\Microsoft\\Windows\\[^\s'\"]+|CurrentVersion\\Run(?:Once)?)"),
    "commands_and_lolbins": re.compile(r"(?i)\b(?:powershell(?:\.exe)?|cmd\.exe|certutil|mshta|schtasks|vssadmin|wmic|regsvr32|rundll32|bcdedit|curl\s|wget\s|chmod\s+\+x|/bin/(?:sh|bash)|nc\s+-e)\b"),
    "file_paths": re.compile(r"(?i)(?:[A-Z]:\\(?:Windows|Users|ProgramData|Temp)\\[^\s'\"]{2,120}|/(?:etc|tmp|var|proc|root|usr/bin)/[A-Za-z0-9._/-]{2,100})"),
    "crypto_wallets": re.compile(r"(?:\bbc1[a-z0-9]{25,60}\b|\b0x[a-fA-F0-9]{40}\b|\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b)"),
    "anti_vm_debug": re.compile(r"(?i)\b(?:vmware|virtualbox|vboxguest|vboxservice|qemu|sandboxie|sbiedll|isdebuggerpresent|checkremotedebuggerpresent|ntqueryinformationprocess|outputdebugstring|ptrace|wine_get_unix_file_name)\b"),
}


def extract_categorized_strings(data: bytes, *, max_bytes: int = 2 * 1024 * 1024) -> Dict[str, Any]:
    """Extract ASCII + UTF-16LE wide strings and group them into forensic categories."""
    chunk = data[:max_bytes]
    raw_strings: List[str] = []
    seen: set[str] = set()

    for m in _ASCII_STR_RE.finditer(chunk):
        s = m.group(0).decode("ascii", errors="ignore").strip()
        if s and s not in seen:
            seen.add(s)
            raw_strings.append(s)
        if len(raw_strings) >= 4000:
            break

    utf16_count = 0
    for m in _UTF16_STR_RE.finditer(chunk):
        s = m.group(0).decode("utf-16le", errors="ignore").strip()
        if s and s not in seen:
            seen.add(s)
            raw_strings.append(s)
            utf16_count += 1
        if len(raw_strings) >= 5000:
            break

    categories: Dict[str, List[str]] = {k: [] for k in _CAT_PATTERNS}
    interesting: List[str] = []

    for s in raw_strings:
        matched_any = False
        for cat, pat in _CAT_PATTERNS.items():
            if pat.search(s):
                matched_any = True
                if len(categories[cat]) < 20 and s not in categories[cat]:
                    categories[cat].append(s[:180])
        if not matched_any and len(interesting) < 40 and 8 <= len(s) <= 120 and " " in s:
            interesting.append(s)

    return {
        "total_extracted": len(raw_strings),
        "utf16_count": utf16_count,
        "categories": {k: v for k, v in categories.items() if v},
        "sample_strings": interesting[:30],
    }


# ---- Pure-Stdlib 64-Bucket MinHash Fingerprinting ----
# Deterministic universal hash coefficients for 64 MinHash permutations
_MINHASH_K = 64
_MINHASH_A = [(2654435761 * (i + 1) + 1013904223) & 0xFFFFFFFF | 1 for i in range(_MINHASH_K)]
_MINHASH_B = [(1664525 * (i + 7) + 374761393) & 0xFFFFFFFF for i in range(_MINHASH_K)]


def compute_minhash(data: bytes, *, max_sample: int = 131_072) -> List[int]:
    """Compute a deterministic 64-int MinHash byte-4gram fingerprint for offline variant similarity."""
    if len(data) < 8:
        return []
    if len(data) > max_sample:
        # Take head + middle + tail slices so large binaries still fingerprint in <15ms
        third = max_sample // 3
        mid = len(data) // 2 - third // 2
        sample = data[:third] + data[mid : mid + third] + data[-third:]
    else:
        sample = data

    # Build deduplicated 4-byte shingle hashes (stride 2 for speed on larger blobs)
    stride = 1 if len(sample) <= 16384 else 2
    shingles: set[int] = set()
    for i in range(0, len(sample) - 3, stride):
        shingles.add(zlib.crc32(sample[i : i + 4]) & 0xFFFFFFFF)
        if len(shingles) >= 12000:
            break

    if not shingles:
        return []

    sig = [0xFFFFFFFF] * _MINHASH_K
    for h in shingles:
        for i in range(_MINHASH_K):
            val = (_MINHASH_A[i] * h + _MINHASH_B[i]) & 0xFFFFFFFF
            if val < sig[i]:
                sig[i] = val
    return sig


def minhash_similarity(sig_a: List[int], sig_b: List[int]) -> float:
    """Return estimated Jaccard similarity [0.0, 1.0] between two 64-int MinHash signatures."""
    if not sig_a or not sig_b or len(sig_a) != len(sig_b):
        return 0.0
    matches = sum(1 for a, b in zip(sig_a, sig_b) if a == b)
    return round(matches / len(sig_a), 3)


def run_offline_forensics(
    bundle: ArtifactBundle,
    data: bytes,
    text: str = "",
) -> Dict[str, Any]:
    """Run offline deobfuscation, categorized binary strings, and MinHash computation on an artifact."""
    forensics: Dict[str, Any] = {}
    prefix = bundle.artifact_id[:12]

    # 1. Multi-layer script/email/document deobfuscation
    if text:
        layers = deobfuscate_layers(text)
        if layers:
            forensics["decoded_layers"] = layers
            bundle.add_signal(
                Signal(
                    signal_id=f"{prefix}:deobf_layers",
                    category="static_analysis",
                    source="offline_forensics",
                    title=f"Multi-Layer Obfuscation Unwrapped ({len(layers)} layer(s): {', '.join(sorted({l['method'] for l in layers})[:3])})",
                    description="Automatically decoded hidden payload layer(s) offline for inspection.",
                    severity=min(0.88, 0.55 + 0.10 * len(layers)),
                    weight=category_weight(bundle.artifact_type, "static_analysis"),
                    reliability=0.86,
                    direction="malicious",
                    evidence_ref=f"forensics:layers:{len(layers)}",
                )
            )

    # 2. Categorized strings for binaries / unknown / archives
    if bundle.artifact_type in {"binary", "unknown", "document", "script"} and len(data) >= 16:
        cat_str = extract_categorized_strings(data)
        if cat_str["categories"] or cat_str["total_extracted"] > 0:
            forensics["categorized_strings"] = cat_str
            cats = cat_str["categories"]
            if cats.get("anti_vm_debug"):
                bundle.add_signal(
                    Signal(
                        signal_id=f"{prefix}:anti_vm_strings",
                        category="behavioral",
                        source="offline_forensics",
                        title=f"Anti-VM / Anti-Debug Indicators ({len(cats['anti_vm_debug'])})",
                        description=f"Found evasion strings: {', '.join(cats['anti_vm_debug'][:4])}",
                        severity=0.72,
                        weight=category_weight(bundle.artifact_type, "behavioral"),
                        reliability=0.82,
                        direction="malicious",
                        evidence_ref="forensics:anti_vm",
                    )
                )
            if cats.get("crypto_wallets"):
                bundle.add_signal(
                    Signal(
                        signal_id=f"{prefix}:crypto_wallets",
                        category="anomaly",
                        source="offline_forensics",
                        title=f"Embedded Cryptocurrency Wallet Address ({len(cats['crypto_wallets'])})",
                        description=f"Wallet address(es) found in binary strings: {', '.join(cats['crypto_wallets'][:2])}",
                        severity=0.62,
                        weight=category_weight(bundle.artifact_type, "anomaly"),
                        reliability=0.78,
                        direction="malicious",
                        evidence_ref="forensics:crypto_wallet",
                    )
                )

    # 3. MinHash fingerprint for offline variant similarity
    if len(data) >= 64:
        sig = compute_minhash(data)
        if sig:
            forensics["minhash"] = sig

    if forensics:
        bundle.metadata["forensics"] = forensics
    bundle.mark_succeeded("offline_forensics")
    return forensics
