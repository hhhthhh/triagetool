"""Shared helpers: hashing, magic bytes, entropy, IOC extraction, allowlist."""

from __future__ import annotations

import hashlib
import ipaddress
import math
import re
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

MAGIC_SIGNATURES: List[Tuple[bytes, str, str]] = [
    (b"MZ", "binary", "pe"),
    (b"\x7fELF", "binary", "elf"),
    (b"\xfe\xed\xfa\xce", "binary", "macho"),
    (b"\xfe\xed\xfa\xcf", "binary", "macho"),
    (b"\xcf\xfa\xed\xfe", "binary", "macho"),
    (b"%PDF-", "document", "pdf"),
    (b"PK\x03\x04", "archive", "zip"),
    (b"PK\x05\x06", "archive", "zip"),
    (b"\x1f\x8b", "archive", "gzip"),
    (b"Rar!\x1a\x07", "archive", "rar"),
    (b"7z\xbc\xaf\x27\x1c", "archive", "7z"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "document", "ole2"),
    (b"{\\rtf", "document", "rtf"),
]

SCRIPT_EXTENSIONS = {
    ".js", ".jse", ".vbs", ".vbe", ".ps1", ".psm1", ".bat", ".cmd",
    ".sh", ".bash", ".py", ".rb", ".pl", ".php", ".hta", ".wsf", ".wsh", ".html", ".htm",
}
BINARY_EXTENSIONS = {".exe", ".dll", ".sys", ".scr", ".com", ".elf", ".so", ".dylib", ".bin"}
ARCHIVE_EXTENSIONS = {".zip", ".tar", ".tgz", ".gz", ".rar", ".7z", ".jar", ".iso"}
DOCUMENT_EXTENSIONS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".rtf", ".docm", ".xlsm"}
EMAIL_EXTENSIONS = {".eml", ".msg"}

OFFICE_ZIP_EXTS = {".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".odt", ".ods"}

URL_RE = re.compile(r"https?://[^\s'\"<>)\]]{4,300}", re.IGNORECASE)
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|co|ru|cn|tk|ml|ga|cf|gq|xyz|top|zip|mov|info|biz|me|shop|online|site|click|link|support|secure|app|dev|cloud|gov|edu|uk|de|fr)\b", re.IGNORECASE)
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
SHA1_RE = re.compile(r"^[0-9a-fA-F]{40}$")
MD5_RE = re.compile(r"^[0-9a-fA-F]{32}$")
ASCII_STRINGS_RE = re.compile(rb"[\x20-\x7e]{5,}")


def compute_hashes(data: bytes) -> Dict[str, str]:
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def detect_magic(data: bytes, filename: str = "") -> Tuple[str, str]:
    """Return (artifact_type, format_tag) based on magic bytes, headers, and extension."""
    ext = Path(filename).suffix.lower() if filename else ""

    for sig, atype, fmt in MAGIC_SIGNATURES:
        if data.startswith(sig):
            if fmt == "zip" and ext in OFFICE_ZIP_EXTS:
                return "document", "ooxml"
            if fmt == "zip" and ext == ".jar":
                return "archive", "jar"
            return atype, fmt

    # PCAP / PCAPNG magic bytes
    if data[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        return "pcap", "pcap"
    if data[:4] == b"\x0a\x0d\x0d\x0a" or ext in {".pcap", ".pcapng", ".cap"}:
        return "pcap", "pcapng" if data[:4] == b"\x0a\x0d\x0d\x0a" else "pcap"

    # tar ustar header at offset 257
    if len(data) > 265 and data[257:262] == b"ustar":
        return "archive", "tar"

    head = data[:4096]
    head_l = head.lower()

    if ext in EMAIL_EXTENSIONS or (
        (b"\nfrom:" in head_l or head_l.startswith(b"from:") or head_l.startswith(b"received:") or head_l.startswith(b"return-path:"))
        and (b"\nsubject:" in head_l or b"\ndate:" in head_l or b"\nmessage-id:" in head_l)
    ):
        return "email", "eml"

    if ext in SCRIPT_EXTENSIONS:
        return "script", ext.lstrip(".")
    if ext in DOCUMENT_EXTENSIONS:
        return "document", ext.lstrip(".")
    if ext in ARCHIVE_EXTENSIONS:
        return "archive", ext.lstrip(".")
    if ext in BINARY_EXTENSIONS:
        return "binary", ext.lstrip(".")

    if head.startswith(b"#!") or any(tok in head_l for tok in (b"<script", b"<html", b"powershell", b"function ", b"import ")):
        return "script", "text_script"

    # Printable text fallback
    if data:
        printable = sum(1 for b in head if 32 <= b <= 126 or b in (9, 10, 13))
        if printable / max(1, len(head)) > 0.85:
            return "script", "text"

    return "unknown", "raw"


def extension_mismatch(filename: str, detected_format: str) -> bool:
    """Detect disguised executables/archives/scripts masquerading as benign extensions."""
    if not filename:
        return False
    ext = Path(filename).suffix.lower()
    if not ext:
        return False
    if detected_format in {"pe", "elf", "macho"} and ext in (DOCUMENT_EXTENSIONS | {".jpg", ".png", ".gif", ".txt", ".pdf"}):
        return True
    if detected_format == "zip" and ext in (DOCUMENT_EXTENSIONS - OFFICE_ZIP_EXTS):
        return True
    if detected_format == "pdf" and ext in {".jpg", ".png", ".txt", ".exe"}:
        return True
    return False


def has_double_extension(filename: str) -> bool:
    """Flag names like invoice.pdf.exe or report.docx.js."""
    parts = [p.lower() for p in Path(filename).name.split(".") if p]
    if len(parts) < 3:
        return False
    last = "." + parts[-1]
    prev = "." + parts[-2]
    benign_lures = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt", ".csv"}
    dangerous = BINARY_EXTENSIONS | {".js", ".jse", ".vbs", ".ps1", ".bat", ".cmd", ".hta", ".scr", ".wsf"}
    return prev in benign_lures and last in dangerous


def classify_indicator(raw: str) -> Tuple[str, str]:
    """Classify a raw string input as (artifact_type, normalized_value)."""
    val = raw.strip()
    if SHA256_RE.match(val):
        return "hash", val.lower()
    if SHA1_RE.match(val):
        return "hash", val.lower()
    if MD5_RE.match(val):
        return "hash", val.lower()
    if val.lower().startswith(("http://", "https://")):
        return "url", val
    try:
        ipaddress.ip_address(val)
        return "ip", val
    except ValueError:
        pass
    if "." in val and " " not in val and "/" not in val and len(val) <= 253:
        return "domain", val.lower().rstrip(".")
    return "unknown", val


def extract_strings(data: bytes, max_strings: int = 400) -> List[str]:
    out: List[str] = []
    for m in ASCII_STRINGS_RE.finditer(data):
        out.append(m.group(0).decode("ascii", errors="ignore"))
        if len(out) >= max_strings:
            break
    return out


def extract_iocs(text: str, max_per_type: int = 25) -> Dict[str, List[str]]:
    urls: List[str] = []
    seen_u: Set[str] = set()
    for m in URL_RE.findall(text):
        cleaned = m.rstrip(".,;:'\")")
        if cleaned not in seen_u:
            seen_u.add(cleaned)
            urls.append(cleaned)
            if len(urls) >= max_per_type:
                break

    ips: List[str] = []
    seen_i: Set[str] = set()
    for ip_str in IPV4_RE.findall(text):
        if ip_str in seen_i:
            continue
        try:
            ip = ipaddress.ip_address(ip_str)
            if ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_multicast:
                continue
        except ValueError:
            continue
        seen_i.add(ip_str)
        ips.append(ip_str)
        if len(ips) >= max_per_type:
            break

    domains: List[str] = []
    seen_d: Set[str] = set()
    for u in urls:
        host = (urlparse(u).hostname or "").lower()
        if host and not _is_ip(host) and host not in seen_d:
            seen_d.add(host)
            domains.append(host)
    if len(domains) < max_per_type:
        for d in DOMAIN_RE.findall(text):
            dl = d.lower()
            if dl not in seen_d:
                seen_d.add(dl)
                domains.append(dl)
                if len(domains) >= max_per_type:
                    break

    return {"urls": urls, "ips": ips, "domains": domains}


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


MULTI_PART_TLDS = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp", "com.br", "com.mx", "co.in"}


def registrable_domain(host: str) -> str:
    """Return the registrable parent domain for RDAP/WHOIS (e.g. login.foo.com -> foo.com)."""
    h = host.strip().lower().rstrip(".")
    if not h or _is_ip(h) or "." not in h:
        return h
    parts = h.split(".")
    if len(parts) <= 2:
        return h
    last_two = ".".join(parts[-2:])
    if last_two in MULTI_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def load_allowlist(path: Optional[str]) -> Set[str]:
    if not path:
        return set()
    p = Path(path)
    if not p.is_file():
        return set()
    entries: Set[str] = set()
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip().lower()
        if line and not line.startswith("#"):
            entries.add(line.split()[0])
    return entries
