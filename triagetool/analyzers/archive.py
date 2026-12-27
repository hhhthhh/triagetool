"""Safe archive extraction (.zip, .tar, .tar.gz, .tgz, .gz) with bomb & traversal guards."""

from __future__ import annotations

import gzip
import io
import os
import shutil
import subprocess
import tarfile
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import List, Tuple

from ..config import (
    DEFAULT_MAX_CHILDREN,
    DEFAULT_MAX_MEMBER_BYTES,
    DEFAULT_MAX_TOTAL_BYTES,
    category_weight,
    source_reliability,
)
from ..models.signals import ArtifactBundle, Signal
from .utils import has_double_extension


@dataclass
class ArchiveMember:
    filename: str
    data: bytes


def _safe_name(name: str) -> str:
    # Strip directory traversal components and null bytes
    cleaned = name.replace("\x00", "").replace("\\", "/")
    base = os.path.basename(cleaned) or "member.bin"
    return base[:160]


def extract_archive(
    bundle: ArtifactBundle,
    data: bytes,
    filename: str,
    *,
    max_children: int = DEFAULT_MAX_CHILDREN,
    max_member_bytes: int = DEFAULT_MAX_MEMBER_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    password: str | None = None,
) -> List[ArchiveMember]:
    """Safely extract members from zip/tar/gz in memory (with optional password for encrypted zip)."""
    members: List[ArchiveMember] = []
    total_read = 0
    encrypted_count = 0
    traversal_detected = False
    bomb_suspected = False
    double_ext_hits: List[str] = []
    pwd_bytes = password.encode("utf-8") if password else None

    try:
        # ZIP
        if data.startswith((b"PK\x03\x04", b"PK\x05\x06")):
            used_7z = False
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    if ".." in info.filename or info.filename.startswith(("/", "\\")):
                        traversal_detected = True
                    if (info.flag_bits & 0x1) and not pwd_bytes:
                        encrypted_count += 1
                        continue
                    if info.file_size > max_member_bytes:
                        bomb_suspected = True
                        continue
                    if info.compress_size > 0 and (info.file_size / info.compress_size) > 100:
                        bomb_suspected = True
                        continue
                    if total_read + info.file_size > max_total_bytes:
                        bomb_suspected = True
                        break
                    if len(members) >= max_children:
                        break
                    try:
                        with zf.open(info, pwd=pwd_bytes) as mf:
                            raw = mf.read(max_member_bytes + 1)
                    except NotImplementedError:
                        # AES-256 encrypted zip (unsupported by stdlib zipfile) -> fall back to 7z CLI
                        used_7z = True
                        break
                    except RuntimeError:
                        encrypted_count += 1
                        continue
                    if len(raw) > max_member_bytes:
                        bomb_suspected = True
                        continue
                    safe = _safe_name(info.filename)
                    if has_double_extension(safe):
                        double_ext_hits.append(safe)
                    total_read += len(raw)
                    members.append(ArchiveMember(filename=safe, data=raw))

            if used_7z:
                members, enc_fail, bomb_7z, dext = _extract_with_7z(
                    data, ".zip", password, max_children, max_member_bytes, max_total_bytes
                )
                encrypted_count = enc_fail
                bomb_suspected = bomb_suspected or bomb_7z
                double_ext_hits.extend(dext)
                if members:
                    bundle.metadata["archive_unlocked_with"] = "7z"

        # 7z / RAR (with optional password via 7z CLI)
        elif data.startswith((b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07")):
            ext = ".7z" if data.startswith(b"7z") else ".rar"
            members, enc_fail, bomb_7z, dext = _extract_with_7z(
                data, ext, password, max_children, max_member_bytes, max_total_bytes
            )
            encrypted_count = enc_fail
            bomb_suspected = bomb_suspected or bomb_7z
            double_ext_hits.extend(dext)
            if members and password:
                bundle.metadata["archive_unlocked_with"] = "7z"

        # GZIP (possibly tar.gz)
        elif data.startswith(b"\x1f\x8b"):
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
                decompressed = gz.read(max_total_bytes + 1)
                if len(decompressed) > max_total_bytes:
                    bomb_suspected = True
                    decompressed = decompressed[:max_total_bytes]
            lower = filename.lower()
            if lower.endswith((".tar.gz", ".tgz")) or (len(decompressed) > 265 and decompressed[257:262] == b"ustar"):
                members, trav, bomb, dext = _extract_tar(decompressed, max_children, max_member_bytes, max_total_bytes)
                traversal_detected = traversal_detected or trav
                bomb_suspected = bomb_suspected or bomb
                double_ext_hits.extend(dext)
            else:
                stem = Path(filename).stem or "payload.bin"
                safe = _safe_name(stem)
                members.append(ArchiveMember(filename=safe, data=decompressed))

        # Plain TAR
        elif len(data) > 265 and data[257:262] == b"ustar":
            members, traversal_detected, bomb_suspected, double_ext_hits = _extract_tar(
                data, max_children, max_member_bytes, max_total_bytes
            )
        else:
            bundle.mark_no_data("archive_analysis")
            return []

    except (zipfile.BadZipFile, tarfile.TarError, OSError, EOFError, RuntimeError) as exc:
        bundle.mark_failed("archive_analysis", str(exc))
        return []

    if encrypted_count:
        bundle.add_signal(
            Signal(
                signal_id=f"{bundle.artifact_id[:12]}:encrypted_archive",
                category="anomaly",
                source="archive_heuristic",
                title="Password-Protected Archive Entries",
                description=f"{encrypted_count} encrypted file(s) could not be inspected (common evasion technique).",
                severity=0.58,
                weight=category_weight("archive", "anomaly"),
                reliability=source_reliability("archive_heuristic"),
                direction="malicious",
                evidence_ref="archive:encrypted",
            )
        )
    if traversal_detected:
        bundle.add_signal(
            Signal(
                signal_id=f"{bundle.artifact_id[:12]}:zip_slip",
                category="behavioral",
                source="archive_heuristic",
                title="Archive Path Traversal (Zip-Slip) Attempt",
                description="Archive contains member paths with '..' or absolute prefixes.",
                severity=0.82,
                weight=category_weight("archive", "behavioral"),
                reliability=source_reliability("archive_heuristic"),
                direction="malicious",
                evidence_ref="archive:traversal",
            )
        )
    if bomb_suspected:
        bundle.add_signal(
            Signal(
                signal_id=f"{bundle.artifact_id[:12]}:zip_bomb",
                category="anomaly",
                source="archive_heuristic",
                title="Suspicious Compression Ratio / Archive Bomb Limit Hit",
                description="Extraction capped to prevent resource exhaustion.",
                severity=0.72,
                weight=category_weight("archive", "anomaly"),
                reliability=source_reliability("archive_heuristic"),
                direction="malicious",
                evidence_ref="archive:ratio",
            )
        )
    for dext in double_ext_hits[:5]:
        bundle.add_signal(
            Signal(
                signal_id=f"{bundle.artifact_id[:12]}:double_ext:{dext[:20]}",
                category="anomaly",
                source="archive_heuristic",
                title=f"Double Extension Inside Archive: {dext}",
                description="Filename disguises an executable or script behind a benign document/media extension.",
                severity=0.76,
                weight=category_weight("archive", "anomaly"),
                reliability=source_reliability("archive_heuristic"),
                direction="malicious",
                evidence_ref=f"member:{dext}",
            )
        )

    bundle.metadata["archive_member_count"] = len(members)
    bundle.mark_succeeded("archive_analysis")
    return members


def _extract_with_7z(
    data: bytes,
    ext: str,
    password: str | None,
    max_children: int,
    max_member_bytes: int,
    max_total_bytes: int,
) -> Tuple[List[ArchiveMember], int, bool, List[str]]:
    """Fallback extractor using `7z` CLI (supports AES-256 ZIP, 7z, and RAR) with pre-extract bomb check."""
    seven_z = shutil.which("7z")
    if not seven_z:
        return [], 1, False, []
    members: List[ArchiveMember] = []
    double_ext: List[str] = []
    total_read = 0
    pwd_arg = f"-p{password}" if password else "-p-"
    with tempfile.TemporaryDirectory() as td:
        arc_path = Path(td) / f"sample{ext}"
        out_dir = Path(td) / "out"
        out_dir.mkdir()
        arc_path.write_bytes(data)

        # Pre-check uncompressed sizes before writing anything to /tmp
        list_proc = subprocess.run([seven_z, "l", "-slt", pwd_arg, str(arc_path)], capture_output=True, text=True, timeout=10, check=False)
        listed_total = 0
        for line in (list_proc.stdout or "").splitlines():
            if line.startswith("Size = "):
                try:
                    sz = int(line.split("=", 1)[1].strip())
                except ValueError:
                    continue
                if sz > max_member_bytes:
                    return [], 0, True, []
                listed_total += sz
                if listed_total > max_total_bytes:
                    return [], 0, True, []

        cmd = [seven_z, "e", "-y", f"-o{out_dir}", pwd_arg, str(arc_path)]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15, check=False)
        combined_err = (proc.stderr or "") + (proc.stdout or "")
        if proc.returncode != 0 and any(tok in combined_err.lower() for tok in ("wrong password", "can not open encrypted", "data error in encrypted")):
            return [], 1, False, []
        enc_fail = 0
        for fp in sorted(out_dir.iterdir()):
            if not fp.is_file():
                continue
            if len(members) >= max_children:
                break
            size = fp.stat().st_size
            if size > max_member_bytes or total_read + size > max_total_bytes:
                continue
            raw = fp.read_bytes()
            safe = _safe_name(fp.name)
            if has_double_extension(safe):
                double_ext.append(safe)
            total_read += len(raw)
            members.append(ArchiveMember(filename=safe, data=raw))
    return members, enc_fail, False, double_ext


def _extract_tar(
    data: bytes, max_children: int, max_member_bytes: int, max_total_bytes: int
) -> Tuple[List[ArchiveMember], bool, bool, List[str]]:
    members: List[ArchiveMember] = []
    total_read = 0
    traversal = False
    bomb = False
    double_ext: List[str] = []
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
        for info in tf.getmembers():
            if not info.isfile():
                continue
            if ".." in info.name or info.name.startswith(("/", "\\")):
                traversal = True
            if info.size > max_member_bytes:
                bomb = True
                continue
            if total_read + info.size > max_total_bytes:
                bomb = True
                break
            if len(members) >= max_children:
                break
            f = tf.extractfile(info)
            if f is None:
                continue
            raw = f.read(max_member_bytes + 1)
            if len(raw) > max_member_bytes:
                bomb = True
                continue
            safe = _safe_name(info.name)
            if has_double_extension(safe):
                double_ext.append(safe)
            total_read += len(raw)
            members.append(ArchiveMember(filename=safe, data=raw))
    return members, traversal, bomb, double_ext
