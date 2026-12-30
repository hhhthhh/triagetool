"""Hybrid dynamic/sandbox detonation: hardened local Docker + free cloud sandboxes.

ALL detonation is strictly opt-in via explicit manual user action (never automatic).

Local Docker Lockdown (defense-in-depth):
  --network=none                       No network namespace (zero egress/LAN/host)
  --read-only                          Immutable root filesystem
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=32m   Bounded, non-exec /tmp
  --cap-drop=ALL                       Zero Linux capabilities
  --security-opt=no-new-privileges:true Prevents setuid/setgid escalation
  --user=65534:65534                   Unprivileged nobody:nogroup
  --ipc=none                           Blocks shared-memory IPC
  --pids-limit=64                      Blocks fork bombs
  --memory=256m --memory-swap=256m     Caps RAM & disables swap
  --cpus=0.5                           Caps CPU
  --ulimit fsize=10485760:10485760     10 MB max file size
  --ulimit nofile=64:64                64 max open files
  -v <host_tmp>:/sample:ro             Sample mounted strictly read-only
  --rm + explicit `docker rm -f`       Container always destroyed on exit/timeout
"""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .config import RuntimeConfig, category_weight
from .models.signals import ArtifactBundle, Signal, TriageResult
from .scoring.engine import apply_guardrails, compute_confidence, compute_risk_score, confidence_label, recommended_action, verdict_from_score

SANDBOX_DOCKERFILES_DIR = Path(__file__).resolve().parent / "sandboxes"
DOCKER_SANDBOX_IMAGE = os.environ.get("TRIAGETOOL_SANDBOX_IMAGE", "python:3.12-slim")
DOCKER_LINUX_IMAGE = os.environ.get("TRIAGETOOL_SANDBOX_LINUX_IMAGE", "triagetool-sandbox-linux:latest")
DOCKER_WINE_IMAGE = os.environ.get("TRIAGETOOL_SANDBOX_WINE_IMAGE", "triagetool-sandbox-wine:latest")
DOCKER_PCAP_IMAGE = os.environ.get("TRIAGETOOL_SANDBOX_PCAP_IMAGE", "triagetool-sandbox-pcap:latest")

DOCKER_HARDENING_FLAGS = [
    "--rm",
    "--network=none",
    "--read-only",
    "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=32m",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges:true",
    "--user=65534:65534",
    "--ipc=none",
    "--pids-limit=64",
    "--memory=256m",
    "--memory-swap=256m",
    "--cpus=0.5",
    "--ulimit", "fsize=10485760:10485760",
    "--ulimit", "nofile=64:64",
]

DOCKER_WINE_HARDENING_FLAGS = [
    "--rm",
    "--network=none",
    "--read-only",
    "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=192m",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges:true",
    "--user=65534:65534",
    "--ipc=none",
    "--pids-limit=128",
    "--memory=768m",
    "--memory-swap=768m",
    "--cpus=1.0",
    "--ulimit", "fsize=20971520:20971520",
    "--ulimit", "nofile=256:256",
]

# Simple shell/syscall heuristics parsed from execution output / strace / WINEDEBUG
SUSPICIOUS_EXEC_RE = re.compile(
    r"(?i)(?:/etc/passwd|/etc/shadow|/root/\.ssh|~/.ssh|\bcrontab\b|"
    r"(?<![./])\b(?:curl|wget|nc|ncat|perl|chmod\s+\+x|"
    r"cmd\.exe|powershell(?:\.exe)?|schtasks|vssadmin|wmic|bcdedit|certutil|mshta|regsvr32|rundll32)\b|"
    r"(?:/bin/(?:sh|bash|dash)))"
)
NET_ATTEMPT_RE = re.compile(
    r"(?i)(?:connect\([^)\n]{1,80}\)|WSAConnect\([^)\n]{0,80}\)|InternetOpen[AW]?|WinHttpOpen|URLDownloadToFile|"
    r"Temporary failure in name resolution|Name or service not known|Network is unreachable|"
    r"Connection refused|WSAEHOSTUNREACH|WSAENETUNREACH|https?://[^\s'\"]+)"
)
WINE_REG_PERSIST_RE = re.compile(
    r"(?i)(?:CurrentVersion\\+Run(?:Once)?|Winlogon|Image File Execution Options|Services\\+[A-Za-z0-9_.-]+|AppInit_DLLs)"
)

# ELF e_machine -> (arch_name, qemu_user_static_binary)
ELF_MACHINE_MAP: Dict[int, Tuple[str, Optional[str]]] = {
    0x3E: ("x86_64", None),
    0x03: ("i386", "qemu-i386-static"),
    0xB7: ("aarch64", "qemu-aarch64-static"),
    0x28: ("arm", "qemu-arm-static"),
    0x08: ("mips", "qemu-mips-static"),
    0xF3: ("riscv64", "qemu-riscv64-static"),
    0x14: ("ppc", "qemu-ppc-static"),
    0x15: ("ppc64le", "qemu-ppc64le-static"),
    0x16: ("s390x", "qemu-s390x-static"),
    0x02: ("sparc", "qemu-sparc-static"),
    0x2B: ("sparc64", "qemu-sparc64-static"),
    0x2A: ("sh4", "qemu-sh4-static"),
    0x04: ("m68k", "qemu-m68k-static"),
}

PE_MACHINE_MAP: Dict[int, str] = {
    0x8664: "x86_64",
    0x014C: "x86",
    0xAA64: "arm64",
    0x01C4: "arm",
}

MACHO_MAGICS = {
    b"\xcf\xfa\xed\xfe",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xfe\xed\xfa\xce",
    b"\xca\xfe\xba\xbe",
}


class SandboxProvisionRequired(RuntimeError):
    """Raised when a required local sandbox Docker image is not built yet."""

    def __init__(self, kind: str, image: str, message: str) -> None:
        super().__init__(message)
        self.kind = kind
        self.image = image


def _host_arch() -> str:
    m = platform.machine().lower()
    if m in {"amd64", "x86_64"}:
        return "x86_64"
    if m in {"arm64", "aarch64"}:
        return "aarch64"
    return m


def _parse_elf_arch(data: bytes) -> Tuple[str, Optional[str]]:
    if len(data) < 20 or not data.startswith(b"\x7fELF"):
        return "unknown", None
    ei_data = data[5]  # 1 = little-endian, 2 = big-endian
    endian = "<" if ei_data == 1 else ">"
    e_machine = struct.unpack(f"{endian}H", data[18:20])[0]
    arch, qemu_bin = ELF_MACHINE_MAP.get(e_machine, (f"elf-0x{e_machine:x}", None))
    if e_machine == 0x08 and ei_data == 1:
        arch, qemu_bin = "mipsel", "qemu-mipsel-static"
    # If binary matches host arch, no qemu-user wrapper needed
    if arch == _host_arch():
        return arch, None
    return arch, qemu_bin


def _parse_pe_info(data: bytes) -> Tuple[str, bool]:
    """Return (arch, is_dll) from PE header."""
    if len(data) < 0x40 or not data.startswith(b"MZ"):
        return "x86", False
    try:
        pe_off = struct.unpack("<I", data[0x3C:0x40])[0]
        if pe_off + 24 <= len(data) and data[pe_off : pe_off + 4] == b"PE\x00\x00":
            machine = struct.unpack("<H", data[pe_off + 4 : pe_off + 6])[0]
            chars = struct.unpack("<H", data[pe_off + 22 : pe_off + 24])[0]
            return PE_MACHINE_MAP.get(machine, f"pe-0x{machine:x}"), bool(chars & 0x2000)
    except struct.error:
        pass
    return "x86", False


def detect_execution_profile(data: bytes, filename: str, cfg: Optional[RuntimeConfig] = None) -> Dict[str, Any]:
    """Inspect magic bytes, headers, and extension to choose the exact sandbox runtime & architecture."""
    ext = Path(filename).suffix.lower()
    has_qemu_win = bool(cfg and cfg.qemu_windows_image and Path(str(cfg.qemu_windows_image)).is_file())
    has_qemu_lin = bool(cfg and cfg.qemu_linux_image and Path(str(cfg.qemu_linux_image)).is_file())

    if data.startswith(b"\x7fELF"):
        arch, qemu_bin = _parse_elf_arch(data)
        emulated = qemu_bin is not None
        engine = "docker"
        req_image = DOCKER_LINUX_IMAGE if emulated else DOCKER_LINUX_IMAGE
        label = (
            f"Linux ELF ({arch} via {qemu_bin}) → Docker Multi-Arch"
            if emulated
            else f"Linux ELF ({arch}) → Docker Linux"
        )
        return {
            "target_os": "linux",
            "arch": arch,
            "format": "elf",
            "qemu_user_bin": qemu_bin,
            "recommended_engine": engine,
            "required_image": req_image,
            "required_image_kind": "linux",
            "supported_locally": True,
            "qemu_vm_available": has_qemu_lin,
            "label": label,
        }

    if data.startswith(b"MZ"):
        arch, is_dll = _parse_pe_info(data)
        fmt = "pe_dll" if (is_dll or ext == ".dll") else "pe_exe"
        engine = "qemu" if has_qemu_win else "wine"
        label = (
            f"Windows PE ({arch} {'.dll' if is_dll else '.exe'}) → QEMU/KVM VM"
            if engine == "qemu"
            else f"Windows PE ({arch} {'.dll' if is_dll else '.exe'}) → Docker Wine"
        )
        return {
            "target_os": "windows",
            "arch": arch,
            "format": fmt,
            "qemu_user_bin": None,
            "recommended_engine": engine,
            "required_image": None if engine == "qemu" else DOCKER_WINE_IMAGE,
            "required_image_kind": None if engine == "qemu" else "wine",
            "supported_locally": True,
            "qemu_vm_available": has_qemu_win,
            "label": label,
        }

    if len(data) >= 4 and data[:4] in MACHO_MAGICS:
        return {
            "target_os": "macos",
            "arch": "macho",
            "format": "macho",
            "qemu_user_bin": None,
            "recommended_engine": "hybrid_analysis",
            "required_image": None,
            "required_image_kind": None,
            "supported_locally": False,
            "qemu_vm_available": False,
            "label": "macOS Mach-O → Cloud Sandbox (not locally virtualizable)",
        }

    if ext in {".bat", ".cmd", ".vbs", ".wsf", ".ps1"}:
        engine = "qemu" if has_qemu_win else "wine"
        return {
            "target_os": "windows",
            "arch": "script",
            "format": ext.lstrip("."),
            "qemu_user_bin": None,
            "recommended_engine": engine,
            "required_image": None if engine == "qemu" else DOCKER_WINE_IMAGE,
            "required_image_kind": None if engine == "qemu" else "wine",
            "supported_locally": True,
            "qemu_vm_available": has_qemu_win,
            "label": f"Windows {ext} script → {'QEMU/KVM VM' if engine == 'qemu' else 'Docker Wine'}",
        }

    if ext in {".py", ".sh", ".bash", ".js", ".mjs"} or data.startswith(b"#!"):
        return {
            "target_os": "linux",
            "arch": "script",
            "format": ext.lstrip(".") or "shell",
            "qemu_user_bin": None,
            "recommended_engine": "docker",
            "required_image": DOCKER_LINUX_IMAGE,
            "required_image_kind": "linux",
            "supported_locally": True,
            "qemu_vm_available": has_qemu_lin,
            "label": f"Script ({ext or '#!'}) → Docker Linux",
        }

    head_txt = data[:1024].decode("latin-1", errors="ignore")
    if ext == ".eml" or ("From:" in head_txt and ("Subject:" in head_txt or "MIME-Version:" in head_txt)):
        return {
            "target_os": "email",
            "arch": "bundle",
            "format": "eml",
            "qemu_user_bin": None,
            "recommended_engine": "email_bundle",
            "required_image": None,
            "required_image_kind": None,
            "supported_locally": True,
            "qemu_vm_available": False,
            "label": "Email (.eml) → Unpack, Hash, Check TIPs & Detonate Attachments",
        }

    return {
        "target_os": "unknown",
        "arch": "unknown",
        "format": ext.lstrip(".") or "binary",
        "qemu_user_bin": None,
        "recommended_engine": "hybrid_analysis",
        "required_image": None,
        "required_image_kind": None,
        "supported_locally": False,
        "qemu_vm_available": False,
        "label": f"Unsupported local format ({ext or 'unknown'}) → Cloud Sandbox",
    }


def _docker_image_exists(image: str) -> bool:
    if not shutil.which("docker"):
        return False
    res = subprocess.run(["docker", "image", "inspect", image], capture_output=True, text=True, timeout=5, check=False)
    return res.returncode == 0


def _ensure_docker_daemon() -> str:
    if not shutil.which("docker"):
        raise RuntimeError("Docker CLI is not installed on this machine.")
    probe = subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"], capture_output=True, text=True, timeout=5, check=False)
    if probe.returncode != 0:
        err = (probe.stderr or probe.stdout or "").strip()
        if "permission denied" in err.lower():
            raise RuntimeError(
                "Docker daemon permission denied on /var/run/docker.sock. "
                "Add your user to the 'docker' group (sudo usermod -aG docker $USER) and re-login."
            )
        raise RuntimeError(
            f"Docker daemon is not running or unreachable. Start Docker / Docker Desktop first. Detail: {err[:220]}"
        )
    return (probe.stdout or "").strip()


_SANDBOX_STATUS_CACHE: Tuple[float, Optional[Dict[str, Any]]] = (0.0, None)
_SELF_MOUNTS_CACHE: Tuple[float, Optional[List[Dict[str, Any]]]] = (0.0, None)


def _running_in_docker() -> bool:
    """Detect whether triagetool itself is executing inside a container."""
    return Path("/.dockerenv").exists() or os.environ.get("TRIAGETOOL_IN_CONTAINER", "").strip() == "1"


def _detect_self_container_id() -> Optional[str]:
    """Best-effort detection of our own container ID when running Docker-out-of-Docker (DooD)."""
    for proc_file, pattern in (
        (Path("/proc/self/mountinfo"), r"/docker/containers/([0-9a-f]{12,64})/"),
        (Path("/proc/self/cgroup"), r"(?:docker[-/]|containers/)([0-9a-f]{12,64})"),
    ):
        try:
            if proc_file.is_file():
                txt = proc_file.read_text(encoding="utf-8", errors="ignore")
                m = re.search(pattern, txt)
                if m:
                    return m.group(1)
        except OSError:
            pass
    host = (os.environ.get("HOSTNAME") or "").strip()
    if re.fullmatch(r"[0-9a-f]{12,64}", host):
        return host
    return host or None


def _self_container_mounts(*, force_refresh: bool = False) -> List[Dict[str, Any]]:
    """Inspect this container's mounts via Docker socket so sibling containers get real host paths."""
    global _SELF_MOUNTS_CACHE
    now = time.time()
    ts, cached = _SELF_MOUNTS_CACHE
    if not force_refresh and cached is not None and (now - ts) < 60.0:
        return list(cached)
    if not shutil.which("docker"):
        return []
    cid = _detect_self_container_id()
    if not cid:
        return []
    try:
        proc = subprocess.run(
            ["docker", "inspect", cid, "--format", "{{json .Mounts}}"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return []
        mounts = json.loads(proc.stdout.strip())
        if isinstance(mounts, list):
            _SELF_MOUNTS_CACHE = (now, mounts)
            return list(mounts)
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        pass
    return []


def _resolve_container_host_path(container_path: Path) -> Optional[str]:
    """Map an in-container path to its host daemon path using this container's Docker mounts."""
    target = Path(container_path).resolve()
    mounts = [m for m in _self_container_mounts() if isinstance(m, dict) and m.get("Destination") and m.get("Source")]
    mounts.sort(key=lambda m: len(str(m["Destination"])), reverse=True)
    for m in mounts:
        dest = Path(str(m["Destination"])).resolve()
        try:
            rel = target.relative_to(dest)
        except ValueError:
            continue
        source = Path(str(m["Source"]))
        return str(source if str(rel) == "." else (source / rel))
    return None


def _to_docker_host_path(container_path: Path) -> str:
    """Translate a local staging path into the path the host Docker daemon should bind-mount.

    When triagetool runs natively on the host, returns ``str(container_path)`` unchanged.
    When triagetool runs inside a container (Docker Compose / Portainer) talking to the
    host ``/var/run/docker.sock``, maps ``TRIAGETOOL_SANDBOX_TMPDIR`` using either the
    explicit ``TRIAGETOOL_SANDBOX_HOST_TMPDIR`` override or automatic ``docker inspect``
    mount discovery (supporting both bind mounts and named volumes).
    """
    explicit_host = (os.environ.get("TRIAGETOOL_SANDBOX_HOST_TMPDIR") or "").strip()
    if explicit_host:
        root = _sandbox_temp_root().resolve()
        target = Path(container_path).resolve()
        try:
            rel = target.relative_to(root)
            return str(Path(explicit_host) if str(rel) == "." else (Path(explicit_host) / rel))
        except ValueError:
            pass
    if not _running_in_docker():
        return str(container_path)
    mapped = _resolve_container_host_path(container_path)
    if mapped:
        return mapped
    raise RuntimeError(
        f"triagetool is running inside a container, but '{_sandbox_temp_root()}' is not backed by a "
        "shared Docker volume or bind mount and TRIAGETOOL_SANDBOX_HOST_TMPDIR is not set. "
        "Mount a volume at /data/sandbox (or set TRIAGETOOL_SANDBOX_HOST_TMPDIR) so sibling "
        "sandbox containers can access staged samples."
    )


def sandbox_status(cfg: Optional[RuntimeConfig] = None, *, force_refresh: bool = False) -> Dict[str, Any]:
    """Inspect host Docker, custom sandbox images, and QEMU/KVM readiness (cached 15s)."""
    global _SANDBOX_STATUS_CACHE
    now = time.time()
    cached_ts, cached_val = _SANDBOX_STATUS_CACHE
    if not force_refresh and cached_val is not None and (now - cached_ts) < 15.0:
        out = dict(cached_val)
        out["qemu_windows_configured"] = bool(cfg and cfg.qemu_windows_image and Path(str(cfg.qemu_windows_image)).is_file())
        out["qemu_linux_configured"] = bool(cfg and cfg.qemu_linux_image and Path(str(cfg.qemu_linux_image)).is_file())
        return out

    docker_ok = False
    docker_ver = ""
    try:
        docker_ver = _ensure_docker_daemon()
        docker_ok = True
    except RuntimeError:
        pass
    in_container = _running_in_docker()
    sandbox_host_dir: Optional[str] = None
    if in_container and docker_ok:
        try:
            sandbox_host_dir = _to_docker_host_path(_sandbox_temp_root())
        except RuntimeError:
            sandbox_host_dir = None
    kvm_ok = os.path.exists("/dev/kvm") and os.access("/dev/kvm", os.R_OK | os.W_OK)
    res = {
        "docker_running": docker_ok,
        "docker_version": docker_ver,
        "in_container": in_container,
        "sandbox_host_tmpdir": sandbox_host_dir,
        "linux_image": DOCKER_LINUX_IMAGE,
        "linux_image_ready": _docker_image_exists(DOCKER_LINUX_IMAGE) if docker_ok else False,
        "fallback_image_ready": _docker_image_exists(DOCKER_SANDBOX_IMAGE) if docker_ok else False,
        "wine_image": DOCKER_WINE_IMAGE,
        "wine_image_ready": _docker_image_exists(DOCKER_WINE_IMAGE) if docker_ok else False,
        "pcap_image": DOCKER_PCAP_IMAGE,
        "pcap_image_ready": _docker_image_exists(DOCKER_PCAP_IMAGE) if docker_ok else False,
        "qemu_installed": bool(shutil.which("qemu-system-x86_64") and shutil.which("qemu-img")),
        "kvm_available": kvm_ok,
        "qemu_windows_configured": bool(cfg and cfg.qemu_windows_image and Path(str(cfg.qemu_windows_image)).is_file()),
        "qemu_linux_configured": bool(cfg and cfg.qemu_linux_image and Path(str(cfg.qemu_linux_image)).is_file()),
    }
    _SANDBOX_STATUS_CACHE = (now, dict(res))
    return res


def provision_sandbox_image(kind: str, *, timeout: int = 600) -> Dict[str, Any]:
    """Build one of the bundled hardened sandbox Docker images (`linux`, `wine`, or `pcap`)."""
    kind = kind.strip().lower()
    if kind not in {"linux", "wine", "pcap"}:
        raise ValueError("Sandbox image kind must be 'linux', 'wine', or 'pcap'.")
    _ensure_docker_daemon()
    dockerfile = SANDBOX_DOCKERFILES_DIR / f"Dockerfile.{kind}"
    if not dockerfile.is_file():
        raise FileNotFoundError(f"Sandbox Dockerfile missing: {dockerfile}")
    image = {"linux": DOCKER_LINUX_IMAGE, "wine": DOCKER_WINE_IMAGE, "pcap": DOCKER_PCAP_IMAGE}[kind]
    proc = subprocess.run(
        ["docker", "build", "-f", str(dockerfile), "-t", image, str(SANDBOX_DOCKERFILES_DIR)],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "")[-500:]
        raise RuntimeError(f"Failed to build {image} (exit {proc.returncode}): {err}")
    global _SANDBOX_STATUS_CACHE
    _SANDBOX_STATUS_CACHE = (0.0, None)
    return {"ok": True, "kind": kind, "image": image}


def _pcap_storage_dir() -> Path:
    root = Path(os.environ.get("TRIAGETOOL_PCAP_DIR", str(Path.home() / ".cache" / "triagetool" / "pcaps")))
    root.mkdir(parents=True, exist_ok=True)
    return root


def get_pcap_path(pcap_id: str) -> Optional[Path]:
    """Safely resolve a stored PCAP file by hex ID (prevents path traversal)."""
    if not re.fullmatch(r"[0-9a-f]{12,32}", pcap_id or ""):
        return None
    p = _pcap_storage_dir() / f"{pcap_id}.pcap"
    return p if p.is_file() else None


def summarize_pcap(pcap_path: Path) -> Dict[str, Any]:
    """Decode PCAP/PCAPNG via the full safe pcap_analyzer pipeline (DNS, TLS SNI, HTTP, noise-reduced flows)."""
    from .analyzers.pcap_analyzer import parse_pcap_bytes

    return parse_pcap_bytes(pcap_path.read_bytes())


def _save_pcap_artifact(src_pcap: Path, sample_filename: str, *, max_keep: int = 50) -> Optional[Dict[str, Any]]:
    if not src_pcap.is_file() or src_pcap.stat().st_size < 24:
        return None
    pcap_dir = _pcap_storage_dir()
    pcap_id = uuid.uuid4().hex[:16]
    dst = pcap_dir / f"{pcap_id}.pcap"
    shutil.copy2(src_pcap, dst)
    # Prune oldest PCAPs so local cache never grows unbounded
    try:
        existing = sorted(pcap_dir.glob("*.pcap"), key=lambda p: p.stat().st_mtime, reverse=True)
        for old in existing[max_keep:]:
            old.unlink(missing_ok=True)
    except OSError:
        pass
    summary = summarize_pcap(dst)
    safe_stem = re.sub(r"[^A-Za-z0-9._-]", "_", Path(sample_filename).stem)[:40] or "capture"
    return {
        "id": pcap_id,
        "filename": f"{safe_stem}.pcap",
        "path": str(dst),
        "download_url": f"/api/sandbox/pcap/{pcap_id}",
        **summary,
    }


def parse_fakenet_log(log_path: Path) -> Optional[Dict[str, Any]]:
    """Parse structured JSONL telemetry emitted by the zero-egress FakeNet/INetSim sidecar."""
    if not log_path.is_file():
        return None
    transparent_redirect = False
    tls_ready = False
    dns_seen: set[Tuple[str, str]] = set()
    dns_queries: List[Dict[str, str]] = []
    http_requests: List[Dict[str, Any]] = []
    smtp_sessions: List[Dict[str, Any]] = []
    irc_sessions: List[Dict[str, Any]] = []
    ftp_sessions: List[Dict[str, Any]] = []
    raw_beacons: List[Dict[str, Any]] = []
    domains: set[str] = set()
    hardcoded_ips: set[str] = set()
    total_events = 0

    try:
        lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None

    for ln in lines[:300]:
        ln = ln.strip()
        if not ln:
            continue
        try:
            ev = json.loads(ln)
        except Exception:
            continue
        proto = str(ev.get("proto") or "").lower()
        if proto == "meta":
            transparent_redirect = bool(ev.get("transparent_redirect"))
            tls_ready = bool(ev.get("tls_ready"))
            continue
        total_events += 1
        orig_dst = str(ev.get("orig_dst") or "")
        dst_ip = orig_dst.split(":")[0] if ":" in orig_dst else ""
        if dst_ip and dst_ip not in {"127.0.0.1", "0.0.0.0", "198.51.100.10", "10.254.254.1"} and not dst_ip.startswith("172."):
            hardcoded_ips.add(dst_ip)

        if proto == "dns":
            qn = str(ev.get("qname") or "").strip().rstrip(".")
            qt = str(ev.get("qtype") or "A")
            if qn and qn.lower() not in {"localhost", "localdomain"} and not qn.endswith(".arpa"):
                if (qn, qt) not in dns_seen and len(dns_queries) < 40:
                    dns_seen.add((qn, qt))
                    dns_queries.append({"qname": qn, "qtype": qt})
                domains.add(qn.lower())
        elif proto in {"http", "https"}:
            host = str(ev.get("host") or ev.get("sni") or "").strip()
            if host and not re.match(r"^\d+\.\d+\.\d+\.\d+(?::\d+)?$", host) and host.lower() != "localhost":
                domains.add(host.split(":")[0].lower())
            if len(http_requests) < 30:
                http_requests.append({
                    "proto": proto,
                    "method": str(ev.get("method") or "GET"),
                    "host": host,
                    "uri": str(ev.get("uri") or "/"),
                    "orig_dst": orig_dst,
                    "user_agent": str(ev.get("user_agent") or ""),
                    "body_preview": str(ev.get("body_preview") or ""),
                    "status": ev.get("status"),
                    "sni": str(ev.get("sni") or ""),
                    "tls_error": str(ev.get("tls_error") or ""),
                })
        elif proto == "smtp" and len(smtp_sessions) < 10:
            smtp_sessions.append({
                "orig_dst": orig_dst,
                "mail_from": str(ev.get("mail_from") or ""),
                "rcpt_to": list(ev.get("rcpt_to") or [])[:5],
                "commands": list(ev.get("commands") or [])[:8],
                "data_preview": str(ev.get("data_preview") or ""),
            })
        elif proto == "irc" and len(irc_sessions) < 10:
            irc_sessions.append({
                "orig_dst": orig_dst,
                "nick": str(ev.get("nick") or ""),
                "channels": list(ev.get("channels") or [])[:6],
                "messages": list(ev.get("messages") or [])[:8],
            })
        elif proto == "ftp" and len(ftp_sessions) < 10:
            ftp_sessions.append({
                "orig_dst": orig_dst,
                "user": str(ev.get("user") or ""),
                "password": str(ev.get("password") or ""),
                "commands": list(ev.get("commands") or [])[:8],
            })
        elif proto in {"tcp_raw", "udp_raw"} and len(raw_beacons) < 20:
            raw_beacons.append({
                "proto": proto,
                "orig_dst": orig_dst,
                "bytes": int(ev.get("bytes") or 0),
                "payload_ascii": str(ev.get("payload_ascii") or ""),
            })

    return {
        "enabled": True,
        "transparent_redirect": transparent_redirect,
        "tls_ready": tls_ready,
        "total_events": total_events,
        "dns_queries": dns_queries,
        "http_requests": http_requests,
        "smtp_sessions": smtp_sessions,
        "irc_sessions": irc_sessions,
        "ftp_sessions": ftp_sessions,
        "raw_beacons": raw_beacons,
        "contacted_domains": sorted(domains)[:25],
        "contacted_ips": sorted(hardcoded_ips)[:25],
    }


class _ZeroEgressPcapSidecar:
    """Ephemeral `--internal` Docker network + FakeNet/INetSim simulator + tcpdump sidecar."""

    def __init__(self, workdir: Path) -> None:
        self.workdir = workdir
        self.uid = uuid.uuid4().hex[:10]
        self.net_name = f"triagetool-net-{self.uid}"
        self.sidecar_name = f"triagetool-pcap-{self.uid}"
        self.pcap_dir = workdir / "pcap_out"
        self.pcap_file = self.pcap_dir / "capture.pcap"
        self.fakenet_log = self.pcap_dir / "fakenet.jsonl"
        self.resolv_file = workdir / "fakenet_resolv.conf"
        self.network_flag = "--network=none"
        self.extra_flags: List[str] = []

    def __enter__(self) -> "_ZeroEgressPcapSidecar":
        self.pcap_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.pcap_dir, 0o777)
        # Point malware container DNS at TEST-NET-2 so Docker's 127.0.0.11 stub never swallows queries
        self.resolv_file.write_text("nameserver 198.51.100.1\n", encoding="utf-8")
        os.chmod(self.resolv_file, 0o444)
        host_resolv = _to_docker_host_path(self.resolv_file)
        host_pcap_dir = _to_docker_host_path(self.pcap_dir)
        self.extra_flags = ["-v", f"{host_resolv}:/etc/resolv.conf:ro"]
        net = subprocess.run(
            ["docker", "network", "create", "--internal", self.net_name],
            capture_output=True, text=True, timeout=10, check=False,
        )
        if net.returncode != 0:
            raise RuntimeError(f"Failed to create isolated --internal network: {(net.stderr or net.stdout)[:200]}")

        sc = subprocess.run(
            [
                "docker", "run", "-d", "--rm",
                "--name", self.sidecar_name,
                "--network", self.net_name,
                "--cap-add=NET_ADMIN",
                "--dns", "127.0.0.1",
                "--memory=192m", "--memory-swap=192m",
                "--pids-limit=96",
                "-v", f"{host_pcap_dir}:/pcap:rw",
                DOCKER_PCAP_IMAGE,
                "/bin/sh", "-c",
                "if [ -x /opt/start_fakenet.sh ]; then exec /opt/start_fakenet.sh; else python3 /opt/sinkhole.py & exec tcpdump -i any -s 0 -U -w /pcap/capture.pcap; fi",
            ],
            capture_output=True, text=True, timeout=10, check=False,
        )
        if sc.returncode != 0:
            subprocess.run(["docker", "network", "rm", self.net_name], capture_output=True, timeout=5, check=False)
            raise RuntimeError(f"Failed to start FakeNet/PCAP sidecar: {(sc.stderr or sc.stdout)[:200]}")

        # Wait briefly for FakeNet sidecar to finish iptables setup & bind listeners
        deadline = time.time() + 2.5
        while time.time() < deadline:
            if self.fakenet_log.is_file() and self.fakenet_log.stat().st_size > 0:
                break
            time.sleep(0.1)
        time.sleep(0.15)
        self.network_flag = f"--network=container:{self.sidecar_name}"
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        # Flush tcpdump gracefully before removing sidecar & isolated network
        subprocess.run(["docker", "kill", "--signal=SIGINT", self.sidecar_name], capture_output=True, timeout=5, check=False)
        time.sleep(0.35)
        subprocess.run(["docker", "rm", "-f", self.sidecar_name], capture_output=True, timeout=5, check=False)
        subprocess.run(["docker", "network", "rm", self.net_name], capture_output=True, timeout=5, check=False)


def _run_hardened_container(
    cname: str,
    td_path: Path,
    filename: str,
    build_cmd: Any,
    *,
    timeout: int,
    capture_pcap: bool,
    max_stdout: int = 6000,
    max_stderr: int = 6000,
    label: str = "sandbox",
) -> Tuple[str, str, int, bool, Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """Run a hardened Docker container with optional zero-egress FakeNet+PCAP sidecar and guaranteed cleanup."""
    timed_out = False
    stdout = ""
    stderr = ""
    returncode = -1
    pcap_info: Optional[Dict[str, Any]] = None
    fakenet_info: Optional[Dict[str, Any]] = None

    def _exec(net_flag: str, extra_flags: Optional[List[str]] = None) -> None:
        nonlocal timed_out, stdout, stderr, returncode
        cmd = build_cmd(net_flag)
        if extra_flags:
            # Insert extra docker run flags (e.g. FakeNet resolv.conf mount) right after `docker run`
            cmd = cmd[:2] + list(extra_flags) + cmd[2:]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
            stdout = (proc.stdout or "")[:max_stdout]
            stderr = (proc.stderr or "")[:max_stderr]
            returncode = proc.returncode
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            stdout = (exc.stdout.decode("utf-8", errors="ignore") if isinstance(exc.stdout, bytes) else (exc.stdout or ""))[:max_stdout]
            stderr = (exc.stderr.decode("utf-8", errors="ignore") if isinstance(exc.stderr, bytes) else (exc.stderr or ""))[:max_stderr]
        finally:
            subprocess.run(["docker", "rm", "-f", cname], capture_output=True, timeout=5, check=False)

    if capture_pcap:
        with _ZeroEgressPcapSidecar(td_path) as sidecar:
            _exec(sidecar.network_flag, sidecar.extra_flags)
        pcap_info = _save_pcap_artifact(sidecar.pcap_file, filename)
        fakenet_info = parse_fakenet_log(sidecar.fakenet_log)
    else:
        _exec("--network=none")

    low_err = stderr.lower()
    if not timed_out and (
        returncode == 125
        or "cannot connect to the docker daemon" in low_err
        or "failed to connect to the docker api" in low_err
        or low_err.startswith("docker: error")
    ):
        raise RuntimeError(f"Docker failed to start {label} container (exit {returncode}): {stderr.strip()[:260]}")

    return stdout, stderr, returncode, timed_out, pcap_info, fakenet_info


def _sandbox_temp_root() -> Path:
    root = Path(os.environ.get("TRIAGETOOL_SANDBOX_TMPDIR", str(Path.home() / ".cache" / "triagetool" / "sandbox")))
    root.mkdir(parents=True, exist_ok=True)
    return root


def _choose_inner_command(filename: str, data: bytes) -> Tuple[List[str], str, Optional[str]]:
    ext = Path(filename).suffix.lower()
    if data.startswith(b"MZ"):
        raise ValueError("Windows PE (.exe/.dll) uses Docker Wine or QEMU/KVM VM, not the Linux ELF container.")
    if data.startswith(b"\x7fELF"):
        arch, qemu_bin = _parse_elf_arch(data)
        if qemu_bin:
            return [qemu_bin, "-strace", "/sample/target"], f"elf:{arch}", qemu_bin
        if arch != _host_arch():
            raise ValueError(f"Unsupported ELF CPU architecture '{arch}' for local Linux detonation (no qemu-user emulator mapped).")
        return ["/sample/target"], f"elf:{arch}", None
    if ext == ".py":
        return ["python3", "-I", "/sample/target"], "python", None
    if ext in {".sh", ".bash"} or data.startswith(b"#!"):
        return ["/bin/sh", "/sample/target"], "shell", None
    if ext in {".js", ".mjs"}:
        return ["node", "/sample/target"], "node", None
    raise ValueError(f"Unsupported Linux Docker detonation type for '{filename}'. Supports Linux ELF (all arches), .py, .sh, .js.")


def build_docker_sandbox_cmd(
    container_name: str,
    host_dir: str,
    inner_cmd: List[str],
    image: str = DOCKER_LINUX_IMAGE,
    *,
    network_flag: str = "--network=none",
    linger_seconds: int = 0,
) -> List[str]:
    """Build the locked-down `docker run` argument vector."""
    joined = " ".join(inner_cmd)
    if inner_cmd and inner_cmd[0].startswith("qemu-"):
        entry = joined
    else:
        entry = f"if command -v strace >/dev/null 2>&1; then strace -f -e trace=process,network,openat {joined}; else {joined}; fi"
    if linger_seconds > 0:
        # Keep container alive briefly so forked daemons (e.g. Mirai fork()+setsid()) can beacon into the PCAP sinkhole
        entry = f"{entry}; rc=$?; sleep {int(linger_seconds)}; exit $rc"
    flags = [network_flag if f == "--network=none" else f for f in DOCKER_HARDENING_FLAGS]
    return [
        "docker",
        "run",
        "--name", container_name,
        *flags,
        "-v", f"{host_dir}:/sample:ro",
        image,
        "/bin/sh", "-c", entry,
    ]


def detonate_docker(
    data: bytes,
    filename: str,
    *,
    timeout: int = 15,
    auto_provision: bool = False,
    capture_pcap: bool = False,
) -> Dict[str, Any]:
    """Detonate a Linux ELF (any arch via qemu-user-static) or script inside a locked-down Docker container."""
    inner_cmd, runtime_kind, qemu_bin = _choose_inner_command(filename, data)
    _ensure_docker_daemon()

    # Prefer custom multi-arch image; fall back to python:3.12-slim only for native x86_64/py/sh
    image = DOCKER_LINUX_IMAGE
    if not _docker_image_exists(DOCKER_LINUX_IMAGE):
        needs_custom = bool(qemu_bin) or runtime_kind == "node"
        if auto_provision:
            provision_sandbox_image("linux")
        elif needs_custom:
            raise SandboxProvisionRequired(
                "linux",
                DOCKER_LINUX_IMAGE,
                f"Multi-arch Linux sandbox image '{DOCKER_LINUX_IMAGE}' is required to emulate {runtime_kind}. "
                f"Build it once via the UI prompt or `triagetool sandbox setup linux`.",
            )
        elif _docker_image_exists(DOCKER_SANDBOX_IMAGE):
            image = DOCKER_SANDBOX_IMAGE
        else:
            raise SandboxProvisionRequired(
                "linux",
                DOCKER_LINUX_IMAGE,
                f"Sandbox image '{DOCKER_LINUX_IMAGE}' is not built yet. Build it via the UI prompt or `triagetool sandbox setup linux`.",
            )

    if capture_pcap and not _docker_image_exists(DOCKER_PCAP_IMAGE):
        if auto_provision:
            provision_sandbox_image("pcap")
        else:
            raise SandboxProvisionRequired(
                "pcap",
                DOCKER_PCAP_IMAGE,
                f"Zero-egress PCAP capture image '{DOCKER_PCAP_IMAGE}' (~45 MB) is not built yet. "
                f"Build it once via the UI prompt or `triagetool sandbox setup pcap`.",
            )

    cname = f"triagetool-sb-{uuid.uuid4().hex[:10]}"
    sb_root = _sandbox_temp_root()
    pcap_info: Optional[Dict[str, Any]] = None

    with tempfile.TemporaryDirectory(prefix="triagetool_sb_", dir=str(sb_root)) as td:
        td_path = Path(td)
        sample_dir = td_path / "sample"
        sample_dir.mkdir(parents=True, exist_ok=True)
        target = sample_dir / "target"
        target.write_bytes(data)
        os.chmod(sample_dir, 0o555)
        os.chmod(target, 0o555 if runtime_kind.startswith("elf") else 0o444)

        host_sample_dir = _to_docker_host_path(sample_dir)
        stdout, stderr, returncode, timed_out, pcap_info, fakenet_info = _run_hardened_container(
            cname,
            td_path,
            filename,
            lambda net_flag: build_docker_sandbox_cmd(
                cname, host_sample_dir, inner_cmd, image=image, network_flag=net_flag,
                linger_seconds=5 if capture_pcap else 0,
            ),
            timeout=timeout,
            capture_pcap=capture_pcap,
            max_stdout=6000,
            max_stderr=6000,
            label="sandbox",
        )

    # Strip wrapper shell error prefixes (e.g. "/bin/sh: 1: /sample/target: Exec format error")
    # so container harness errors are never misclassified as malicious "/bin/sh" execution.
    clean_stderr_for_scan = re.sub(r"^/bin/sh:\s*\d+:.*$", "", stderr, flags=re.MULTILINE)
    combined = f"{stdout}\n{clean_stderr_for_scan}"
    procs = sorted(set(re.findall(r'execve\("([^"]+)"', combined)))[:12]
    files = sorted(set(re.findall(r'openat\([^,]+,\s*"([^"]+)"', combined)))[:15]
    net_hits = sorted(set(m.group(0)[:100] for m in NET_ATTEMPT_RE.finditer(combined)))[:10]
    susp_hits = sorted(set(m.group(0) for m in SUSPICIOUS_EXEC_RE.finditer(combined)))[:10]

    fn_active = bool(fakenet_info and fakenet_info.get("total_events", 0) > 0)
    exec_err = (not timed_out) and (returncode == 126 or "exec format error" in stderr.lower())
    verdict = "error" if exec_err else ("suspicious" if (net_hits or susp_hits or fn_active or timed_out) else "clean")
    emu_note = f" via {qemu_bin}" if qemu_bin else ""
    summary = (
        f"Ran {runtime_kind}{emu_note} inside {image} "
        f"(exit code {returncode}{', timed out at ' + str(timeout) + 's' if timed_out else ''})."
    )

    return {
        "engine": "sandbox_docker",
        "runtime": runtime_kind,
        "emulated_with": qemu_bin,
        "image": image,
        "verdict": verdict,
        "summary": summary,
        "isolation": [
            "network=simulated-fakenet (zero egress, iptables REDIRECT, PCAP)" if capture_pcap else "network=none (air-gapped)",
            "read-only rootfs", "cap-drop=ALL",
            "no-new-privileges", "user=65534:65534", "ipc=none",
            "pids=64", "mem=256m", "cpus=0.5", "ro-sample-mount",
        ],
        "exit_code": returncode,
        "timed_out": timed_out,
        "processes": procs,
        "files_accessed": [f for f in files if not f.startswith(("/lib", "/usr/lib", "/etc/ld.so"))][:12],
        "network_attempts": net_hits,
        "suspicious_indicators": susp_hits,
        "domains": (fakenet_info or {}).get("contacted_domains") or [],
        "hosts": (fakenet_info or {}).get("contacted_ips") or [],
        "fakenet": fakenet_info,
        "pcap": pcap_info,
        "stdout_preview": stdout[:1200],
        "stderr_preview": stderr[:1200],
    }


def _choose_wine_command(filename: str, data: bytes) -> Tuple[str, str]:
    """Return (shell command inside Wine container, runtime label) for Windows PE & scripts."""
    ext = Path(filename).suffix.lower()
    if data.startswith(b"MZ"):
        arch, is_dll = _parse_pe_info(data)
        if is_dll or ext == ".dll":
            return "wine rundll32 /sample/target.dll,DllRegisterServer", f"pe_dll:{arch}"
        return "wine /sample/target.exe", f"pe_exe:{arch}"
    if ext in {".bat", ".cmd"}:
        return f"wine cmd /c /sample/target{ext}", f"windows_{ext.lstrip('.')}"
    if ext in {".vbs", ".wsf"}:
        return f"wine cscript //B //Nologo /sample/target{ext}", f"windows_{ext.lstrip('.')}"
    if ext == ".ps1":
        return "wine cmd /c powershell -NoProfile -ExecutionPolicy Bypass -File /sample/target.ps1", "windows_ps1"
    raise ValueError(f"Unsupported Wine detonation type for '{filename}'. Supports .exe, .dll, .bat, .cmd, .vbs, .wsf, .ps1.")


def build_wine_sandbox_cmd(
    container_name: str,
    host_dir: str,
    wine_cmd: str,
    image: str = DOCKER_WINE_IMAGE,
    *,
    network_flag: str = "--network=none",
    linger_seconds: int = 0,
) -> List[str]:
    """Build the locked-down headless Wine `docker run` argument vector."""
    tail = f"; rc=$?; sleep {int(linger_seconds)}; exit $rc" if linger_seconds > 0 else ""
    entry = (
        "mkdir -p /tmp/wineprefix && "
        "cp -rs /opt/wineprefix/. /tmp/wineprefix/ && "
        "for f in system.reg user.reg userdef.reg .update-timestamp; do "
        "rm -f /tmp/wineprefix/$f && cp /opt/wineprefix/$f /tmp/wineprefix/$f 2>/dev/null || true; done && "
        "rm -rf /tmp/wineprefix/drive_c/windows/temp && mkdir -p /tmp/wineprefix/drive_c/windows/temp && "
        "export HOME=/tmp WINEPREFIX=/tmp/wineprefix WINEDLLOVERRIDES='mscoree,mshtml=' "
        "WINEDEBUG='-all,+process,+winsock,+reg' && "
        f"{wine_cmd}{tail}"
    )
    flags = [network_flag if f == "--network=none" else f for f in DOCKER_WINE_HARDENING_FLAGS]
    return [
        "docker",
        "run",
        "--name", container_name,
        *flags,
        "-v", f"{host_dir}:/sample:ro",
        image,
        "/bin/sh", "-c", entry,
    ]


def detonate_wine(
    data: bytes,
    filename: str,
    *,
    timeout: int = 25,
    auto_provision: bool = False,
    capture_pcap: bool = False,
) -> Dict[str, Any]:
    """Detonate Windows PE (.exe/.dll) or Windows script inside a locked-down Wine Docker container."""
    wine_cmd, runtime_kind = _choose_wine_command(filename, data)
    _ensure_docker_daemon()

    if not _docker_image_exists(DOCKER_WINE_IMAGE):
        if auto_provision:
            provision_sandbox_image("wine")
        else:
            raise SandboxProvisionRequired(
                "wine",
                DOCKER_WINE_IMAGE,
                f"Windows Wine sandbox image '{DOCKER_WINE_IMAGE}' is not built yet. "
                f"Build it once via the UI prompt or `triagetool sandbox setup wine`.",
            )

    if capture_pcap and not _docker_image_exists(DOCKER_PCAP_IMAGE):
        if auto_provision:
            provision_sandbox_image("pcap")
        else:
            raise SandboxProvisionRequired(
                "pcap",
                DOCKER_PCAP_IMAGE,
                f"Zero-egress PCAP capture image '{DOCKER_PCAP_IMAGE}' (~45 MB) is not built yet. "
                f"Build it once via the UI prompt or `triagetool sandbox setup pcap`.",
            )

    ext = Path(filename).suffix.lower()
    if data.startswith(b"MZ"):
        _, is_dll = _parse_pe_info(data)
        target_name = "target.dll" if (is_dll or ext == ".dll") else "target.exe"
    else:
        target_name = f"target{ext or '.exe'}"

    cname = f"triagetool-wine-{uuid.uuid4().hex[:10]}"
    sb_root = _sandbox_temp_root()
    pcap_info: Optional[Dict[str, Any]] = None

    with tempfile.TemporaryDirectory(prefix="triagetool_wine_", dir=str(sb_root)) as td:
        td_path = Path(td)
        sample_dir = td_path / "sample"
        sample_dir.mkdir(parents=True, exist_ok=True)
        target = sample_dir / target_name
        target.write_bytes(data)
        os.chmod(sample_dir, 0o555)
        os.chmod(target, 0o444)

        host_sample_dir = _to_docker_host_path(sample_dir)
        stdout, stderr, returncode, timed_out, pcap_info, fakenet_info = _run_hardened_container(
            cname,
            td_path,
            filename,
            lambda net_flag: build_wine_sandbox_cmd(
                cname, host_sample_dir, wine_cmd, image=DOCKER_WINE_IMAGE, network_flag=net_flag,
                linger_seconds=5 if capture_pcap else 0,
            ),
            timeout=timeout,
            capture_pcap=capture_pcap,
            max_stdout=12000,
            max_stderr=500000,
            label="Wine",
        )

    wine_noise_procs = ("plugplay.exe", "services.exe", "winedevice.exe", "winemenubuilder.exe", "svchost.exe -k localservicenetworkrestricted", "explorer.exe", "rpcss.exe")
    wine_noise_reg = ("services\\\\mountmgr", "services\\\\tcpip", "services\\\\winebus", "services\\\\winehid", "services\\\\wineusb", "services\\\\nsiproxy", "services\\\\ndis", "image file execution options", "winlogon")
    combined = f"{stdout}\n{stderr}"
    procs = [
        p for p in sorted(set(re.findall(r'(?:CreateProcess[AW]?|starting process)[^\n"]*"([^"]+)"', combined)))
        if not any(n in p.lower() for n in wine_noise_procs)
    ][:12]
    files = sorted(set(re.findall(r'CreateFile[AW]?\s+L?"([^"]+)"', combined)))[:15]
    reg_hits = [
        r for r in sorted(set(m.group(0)[:120] for m in WINE_REG_PERSIST_RE.finditer(combined)))
        if not any(n in r.lower() for n in wine_noise_reg)
    ][:10]
    net_hits = sorted(set(m.group(0)[:100] for m in NET_ATTEMPT_RE.finditer(combined)))[:10]
    susp_hits = sorted(set(m.group(0) for m in SUSPICIOUS_EXEC_RE.finditer(combined)))[:10]

    # Keep stderr preview clean (skip noisy routine Wine trace:reg startup lines)
    interesting_err = [
        ln for ln in stderr.splitlines()
        if ln.strip() and not re.match(r"^[0-9a-f]{4}:trace:(?:reg|process):", ln)
    ]
    stderr_preview = "\n".join(interesting_err)[:1200]

    fn_active = bool(fakenet_info and fakenet_info.get("total_events", 0) > 0)
    verdict = "suspicious" if (net_hits or susp_hits or reg_hits or fn_active or timed_out) else "clean"
    summary = (
        f"Ran {runtime_kind} inside headless Wine ({DOCKER_WINE_IMAGE}) "
        f"(exit code {returncode}{', timed out at ' + str(timeout) + 's' if timed_out else ''})."
    )

    return {
        "engine": "sandbox_wine",
        "runtime": runtime_kind,
        "image": DOCKER_WINE_IMAGE,
        "verdict": verdict,
        "summary": summary,
        "isolation": [
            "network=simulated-fakenet (zero egress, iptables REDIRECT, PCAP)" if capture_pcap else "network=none (air-gapped)",
            "read-only rootfs", "cap-drop=ALL",
            "no-new-privileges", "user=65534:65534", "ipc=none",
            "pids=128", "mem=768m", "cpus=1.0", "ro-sample-mount",
        ],
        "exit_code": returncode,
        "timed_out": timed_out,
        "processes": procs,
        "files_accessed": [f for f in files if not f.lower().startswith(("c:\\windows\\system32", "z:\\usr", "z:\\lib"))][:12],
        "registry_keys": reg_hits,
        "network_attempts": net_hits,
        "suspicious_indicators": susp_hits,
        "domains": (fakenet_info or {}).get("contacted_domains") or [],
        "hosts": (fakenet_info or {}).get("contacted_ips") or [],
        "fakenet": fakenet_info,
        "pcap": pcap_info,
        "stdout_preview": stdout[:1200],
        "stderr_preview": stderr_preview,
    }


def build_qemu_sandbox_cmd(
    overlay_qcow2: str,
    share_dir: str,
    serial_log: str,
    qga_sock: str,
    *,
    memory_mb: int = 2048,
    use_kvm: bool = False,
    pcap_file: Optional[str] = None,
) -> List[str]:
    """Build a zero-network (or restricted-sinkhole PCAP), ephemeral-overlay QEMU/KVM command vector."""
    cmd = [
        "qemu-system-x86_64",
        "-display", "none",
        "-no-reboot",
        "-m", str(memory_mb),
        "-smp", "2",
    ]
    if pcap_file:
        cmd.extend([
            "-netdev", "user,id=n0,restrict=on",
            "-device", "virtio-net-pci,netdev=n0",
            "-object", f"filter-dump,id=f1,netdev=n0,file={pcap_file}",
        ])
    else:
        cmd.extend(["-nic", "none"])
    if use_kvm:
        cmd.extend(["-enable-kvm", "-cpu", "host"])
    cmd.extend([
        "-drive", f"file={overlay_qcow2},format=qcow2,if=virtio",
        "-drive", f"file=fat:ro:{share_dir},format=raw,readonly=on,if=ide",
        "-serial", f"file:{serial_log}",
        "-device", "virtio-serial-pci",
        "-chardev", f"socket,path={qga_sock},server=on,wait=off,id=qga0",
        "-device", "virtserialport,chardev=qga0,name=org.qemu.guest_agent.0",
    ])
    return cmd


def detonate_qemu(
    data: bytes,
    filename: str,
    cfg: RuntimeConfig,
    *,
    timeout: Optional[int] = None,
    capture_pcap: bool = False,
) -> Dict[str, Any]:
    """Detonate a sample inside a full QEMU/KVM VM using an ephemeral CoW overlay and zero egress."""
    if not shutil.which("qemu-system-x86_64") or not shutil.which("qemu-img"):
        raise RuntimeError("QEMU is not installed (`qemu-system-x86_64` and `qemu-img` are required).")

    profile = detect_execution_profile(data, filename, cfg)
    is_windows = profile["target_os"] == "windows"
    base_img = cfg.qemu_windows_image if is_windows else cfg.qemu_linux_image
    if not base_img or not Path(str(base_img)).is_file():
        which = "QEMU Windows VM Image (`qemu_windows_image`)" if is_windows else "QEMU Linux VM Image (`qemu_linux_image`)"
        raise ValueError(
            f"{which} is not configured or not found. Set its .qcow2 path in Settings (see triagetool/sandboxes/QEMU_SETUP.md)."
        )

    use_kvm = os.path.exists("/dev/kvm") and os.access("/dev/kvm", os.R_OK | os.W_OK)
    mem_mb = int(cfg.qemu_memory_mb or 2048)
    run_timeout = int(timeout or cfg.qemu_timeout or 45)
    sb_root = _sandbox_temp_root()
    pcap_info: Optional[Dict[str, Any]] = None

    with tempfile.TemporaryDirectory(prefix="triagetool_qemu_", dir=str(sb_root)) as td:
        td_path = Path(td)
        overlay = td_path / "overlay.qcow2"
        share_dir = td_path / "share"
        share_dir.mkdir(parents=True, exist_ok=True)
        serial_log = td_path / "serial.log"
        qga_sock = td_path / "qga.sock"
        qemu_pcap = td_path / "capture.pcap" if capture_pcap else None

        mk = subprocess.run(
            ["qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", str(Path(str(base_img)).resolve()), str(overlay)],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if mk.returncode != 0:
            raise RuntimeError(f"Failed to create ephemeral QEMU overlay: {(mk.stderr or mk.stdout)[:240]}")

        safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", Path(filename).name) or "sample.bin"
        (share_dir / safe_name).write_bytes(data)
        (share_dir / "triagetool_autorun.bat").write_text(
            f"@echo off\r\necho === triagetool QEMU Windows detonation ===\r\n"
            f"copy %~dp0{safe_name} C:\\Windows\\Temp\\{safe_name} >nul\r\n"
            f"C:\\Windows\\Temp\\{safe_name}\r\n",
            encoding="utf-8",
        )
        (share_dir / "triagetool_autorun.sh").write_text(
            f"#!/bin/sh\necho '=== triagetool QEMU Linux detonation ==='\n"
            f"cp /mnt/sb/{safe_name} /tmp/{safe_name} && chmod +x /tmp/{safe_name}\n"
            f"if command -v strace >/dev/null 2>&1; then strace -f -e trace=process,network,openat /tmp/{safe_name}; else /tmp/{safe_name}; fi\n",
            encoding="utf-8",
        )

        cmd = build_qemu_sandbox_cmd(
            str(overlay), str(share_dir), str(serial_log), str(qga_sock),
            memory_mb=mem_mb, use_kvm=use_kvm,
            pcap_file=str(qemu_pcap) if qemu_pcap else None,
        )
        timed_out = False
        returncode = -1
        stderr = ""
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=run_timeout, check=False)
            returncode = proc.returncode
            stderr = (proc.stderr or "")[:4000]
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            stderr = (exc.stderr.decode("utf-8", errors="ignore") if isinstance(exc.stderr, bytes) else (exc.stderr or ""))[:4000]

        serial_out = serial_log.read_text(encoding="utf-8", errors="replace")[:8000] if serial_log.is_file() else ""
        if qemu_pcap:
            pcap_info = _save_pcap_artifact(qemu_pcap, filename)

    combined = f"{serial_out}\n{stderr}"
    procs = sorted(set(re.findall(r'execve\("([^"]+)"', combined)))[:12]
    files = sorted(set(re.findall(r'openat\([^,]+,\s*"([^"]+)"', combined)))[:15]
    reg_hits = sorted(set(m.group(0)[:120] for m in WINE_REG_PERSIST_RE.finditer(combined)))[:10]
    net_hits = sorted(set(m.group(0)[:100] for m in NET_ATTEMPT_RE.finditer(combined)))[:10]
    susp_hits = sorted(set(m.group(0) for m in SUSPICIOUS_EXEC_RE.finditer(combined)))[:10]

    verdict = "suspicious" if (net_hits or susp_hits or reg_hits) else "clean"
    summary = (
        f"Ran {profile['format']} ({profile['arch']}) in ephemeral QEMU/{'KVM' if use_kvm else 'TCG'} VM "
        f"(base image untouched, {'restricted PCAP' if capture_pcap else '-nic none'}, exit {returncode}"
        f"{', stopped at ' + str(run_timeout) + 's timeout' if timed_out else ''})."
    )
    return {
        "engine": "sandbox_qemu",
        "runtime": f"qemu_{profile['target_os']}:{profile['arch']}",
        "image": Path(str(base_img)).name,
        "verdict": verdict,
        "summary": summary,
        "isolation": [
            "netdev=user,restrict=on (zero egress, PCAP)" if capture_pcap else "nic=none (zero network)",
            "ephemeral CoW overlay (deleted on exit)",
            "ro-fat-sample-drive",
            "kvm" if use_kvm else "tcg-emulation",
            f"mem={mem_mb}m",
            "no-reboot",
        ],
        "exit_code": returncode,
        "timed_out": timed_out,
        "processes": procs,
        "files_accessed": files[:12],
        "registry_keys": reg_hits,
        "network_attempts": net_hits,
        "suspicious_indicators": susp_hits,
        "pcap": pcap_info,
        "stdout_preview": serial_out[:1200],
        "stderr_preview": stderr[:1200],
    }


def _check_tips_batch(
    cfg: RuntimeConfig,
    cache: Any,
    *,
    sha256: Optional[str] = None,
    urls: List[str] = [],
    domains: List[str] = [],
    ips: List[str] = [],
    display_name: str = "artifact",
) -> Tuple[List[Signal], Dict[str, Any]]:
    """Run `run_threat_intel` concurrently across a hash and/or URL/domain/IP indicators."""
    from concurrent.futures import ThreadPoolExecutor
    from .analyzers.threat_intel import run_threat_intel

    tasks: List[Tuple[str, str, Optional[str]]] = []
    if sha256:
        tasks.append(("hash", sha256, sha256))
    for u in urls:
        tasks.append(("url", u, None))
    for d in domains:
        tasks.append(("domain", d, None))
    for ip in ips:
        tasks.append(("ip", ip, None))

    if not tasks:
        return [], {}

    def _run_one(item: Tuple[str, str, Optional[str]]) -> Tuple[List[Signal], Dict[str, Any]]:
        atype, ind, h = item
        b = ArtifactBundle(
            artifact_id=f"{atype}:{ind[:32]}",
            artifact_type=atype,
            display_name=display_name if atype == "hash" else ind,
            metadata={"sha256": h} if h else {},
        )
        run_threat_intel(b, cfg, ind, cache=cache)
        return list(b.signals), dict(b.metadata.get("intel_summary") or {})

    all_sigs: List[Signal] = []
    merged_intel: Dict[str, Any] = {}
    with ThreadPoolExecutor(max_workers=min(4, len(tasks))) as pool:
        for sigs, intel in pool.map(_run_one, tasks):
            all_sigs.extend(sigs)
            merged_intel.update(intel)
    return all_sigs, merged_intel


def detonate_email_bundle(
    data: bytes,
    filename: str,
    cfg: RuntimeConfig,
    *,
    exec_engine: str = "auto",
    timeout: Optional[int] = None,
    auto_provision: bool = False,
    capture_pcap: bool = False,
) -> Dict[str, Any]:
    """Unpack a .eml file, hash & TIP-check every attachment/URL, and detonate runnable attachments."""
    from .analyzers.archive import extract_archive
    from .analyzers.email_analyzer import analyze_email
    from .analyzers.threat_intel import LookupCache
    from .analyzers.utils import compute_hashes, extract_iocs

    strict_offline = bool(cfg.client_profile and cfg.client_profile.get("strict_offline"))
    do_online = bool(cfg.online and not strict_offline)
    cache = LookupCache(cfg.cache_path, ttl_seconds=cfg.cache_ttl_seconds)

    root_hashes = compute_hashes(data)
    root_bundle = ArtifactBundle(
        artifact_id=f"sha256:{root_hashes['sha256']}",
        artifact_type="email",
        display_name=filename,
    )
    attachments, urls, plain_text = analyze_email(root_bundle, data)
    body_iocs = extract_iocs(plain_text or "")
    all_urls = sorted(set(urls) | set(body_iocs.get("urls", [])))[:10]
    all_domains = sorted(set(body_iocs.get("domains", [])))[:10]
    all_ips = sorted(set(body_iocs.get("ips", [])))[:10]

    # 1. Check TIPs concurrently for email-level URLs / domains / IPs
    tip_signals: List[Dict[str, Any]] = []
    if do_online and (all_urls or all_domains or all_ips):
        url_sigs, _ = _check_tips_batch(cfg, cache, urls=all_urls, domains=all_domains, ips=all_ips, display_name=filename)
        for s in url_sigs:
            tip_signals.append(s.to_dict())

    # 2. Expand attachments (and 1 level of nested archives like .zip)
    queue: List[Tuple[str, bytes, str]] = [(a.filename, a.data, "attachment") for a in attachments]
    expanded: List[Tuple[str, bytes, str]] = []
    for fname, raw, rel in queue:
        if len(expanded) >= 12:
            break
        expanded.append((fname, raw, rel))
        if raw.startswith((b"PK\x03\x04", b"PK\x05\x06", b"\x1f\x8b", b"7z\xbc\xaf\x27\x1c", b"Rar!")) or fname.lower().endswith((".zip", ".tar", ".tgz", ".gz")):
            arch_b = ArtifactBundle(artifact_id=f"arch:{fname}", artifact_type="archive", display_name=fname)
            members = extract_archive(arch_b, raw, fname, password=cfg.archive_password)
            for m in members[:8]:
                if len(expanded) < 12:
                    expanded.append((m.filename, m.data, f"extracted:{fname}"))

    artifact_reports: List[Dict[str, Any]] = []
    agg_net: List[str] = []
    agg_reg: List[str] = []
    agg_susp: List[str] = []
    agg_procs: List[str] = []
    agg_files: List[str] = []
    agg_domains: set[str] = set()
    agg_hosts: set[str] = set()
    agg_fakenet: Dict[str, Any] = {
        "enabled": False,
        "transparent_redirect": False,
        "tls_ready": False,
        "total_events": 0,
        "dns_queries": [],
        "http_requests": [],
        "smtp_sessions": [],
        "irc_sessions": [],
        "ftp_sessions": [],
        "raw_beacons": [],
    }
    first_pcap: Optional[Dict[str, Any]] = None
    executed_count = 0
    malicious_tip_hits = 0

    for fname, raw, rel in expanded:
        h = compute_hashes(raw)
        text_preview = raw[:65536].decode("latin-1", errors="ignore")
        c_iocs = extract_iocs(text_preview)
        c_sigs: List[Signal] = []
        c_intel: Dict[str, Any] = {}
        if do_online:
            c_sigs, c_intel = _check_tips_batch(
                cfg,
                cache,
                sha256=h["sha256"],
                urls=c_iocs.get("urls", [])[:4],
                domains=c_iocs.get("domains", [])[:4],
                ips=c_iocs.get("ips", [])[:4],
                display_name=fname,
            )
        c_tip_mal = [s for s in c_sigs if s.direction == "malicious"]
        malicious_tip_hits += len(c_tip_mal)
        for s in c_sigs:
            tip_signals.append(s.to_dict())

        prof = detect_execution_profile(raw, fname, cfg)
        det_report: Optional[Dict[str, Any]] = None
        exec_note = ""
        can_run = (
            prof["supported_locally"] and prof["recommended_engine"] != "email_bundle"
        ) or exec_engine in {"hybrid_analysis", "hatching_triage"}

        if can_run:
            target_eng = exec_engine if exec_engine not in {"auto", "email_bundle"} else str(prof["recommended_engine"])
            try:
                det_report = detonate_auto(
                    raw,
                    fname,
                    cfg,
                    engine=target_eng,
                    timeout=timeout,
                    auto_provision=auto_provision,
                    capture_pcap=capture_pcap,
                )
                executed_count += 1
                agg_net.extend(det_report.get("network_attempts") or [])
                agg_reg.extend(det_report.get("registry_keys") or [])
                agg_susp.extend(det_report.get("suspicious_indicators") or [])
                agg_procs.extend(det_report.get("processes") or [])
                agg_files.extend(det_report.get("files_accessed") or [])
                if not first_pcap and det_report.get("pcap"):
                    first_pcap = det_report["pcap"]
                if det_report.get("fakenet"):
                    fn = det_report["fakenet"]
                    agg_fakenet["enabled"] = True
                    agg_fakenet["transparent_redirect"] = agg_fakenet["transparent_redirect"] or bool(fn.get("transparent_redirect"))
                    agg_fakenet["tls_ready"] = agg_fakenet["tls_ready"] or bool(fn.get("tls_ready"))
                    agg_fakenet["total_events"] += int(fn.get("total_events") or 0)
                    for k in ("dns_queries", "http_requests", "smtp_sessions", "irc_sessions", "ftp_sessions", "raw_beacons"):
                        agg_fakenet[k].extend(fn.get(k) or [])
                    agg_domains.update(fn.get("contacted_domains") or [])
                    agg_hosts.update(fn.get("contacted_ips") or [])
                agg_domains.update(det_report.get("domains") or [])
                agg_hosts.update(det_report.get("hosts") or [])
            except SandboxProvisionRequired:
                raise
            except Exception as exc:
                exec_note = f"Execution error: {exc}"
        else:
            exec_note = "Non-executable attachment — hashed & TIP-checked only."

        artifact_reports.append({
            "filename": fname,
            "relation": rel,
            "size": len(raw),
            "sha256": h["sha256"],
            "md5": h["md5"],
            "profile": prof["label"],
            "tip_malicious_hits": [s.title for s in c_tip_mal][:6],
            "intel_summary": c_intel,
            "detonation": det_report,
            "note": exec_note,
        })

    mal_url_tips = [s for s in tip_signals if s.get("direction") == "malicious"]
    any_susp = bool(agg_net or agg_reg or agg_susp or mal_url_tips or malicious_tip_hits or agg_fakenet["total_events"] > 0)
    verdict = "malicious" if (malicious_tip_hits > 0 or len(mal_url_tips) >= 2) else ("suspicious" if any_susp else "clean")
    merged_fn: Optional[Dict[str, Any]] = None
    if agg_fakenet["enabled"]:
        agg_fakenet["contacted_domains"] = sorted(agg_domains)[:25]
        agg_fakenet["contacted_ips"] = sorted(agg_hosts)[:25]
        merged_fn = agg_fakenet

    return {
        "engine": "sandbox_email_bundle",
        "runtime": "email_bundle",
        "verdict": verdict,
        "summary": (
            f"Processed {len(artifact_reports)} attachment artifact(s) ({executed_count} executed in sandbox), "
            f"checked {len(all_urls)} URL(s) & {len(artifact_reports)} hash(es) against TIPs "
            f"({len(mal_url_tips)} malicious TIP hit(s))."
        ),
        "artifacts": artifact_reports,
        "urls_checked": all_urls,
        "tip_signals": tip_signals[:30],
        "processes": sorted(set(agg_procs))[:12],
        "files_accessed": sorted(set(agg_files))[:12],
        "registry_keys": sorted(set(agg_reg))[:10],
        "network_attempts": sorted(set(agg_net))[:10],
        "suspicious_indicators": sorted(set(agg_susp))[:10],
        "domains": sorted(agg_domains)[:25],
        "hosts": sorted(agg_hosts)[:25],
        "fakenet": merged_fn,
        "pcap": first_pcap,
    }


def detonate_auto(
    data: bytes,
    filename: str,
    cfg: RuntimeConfig,
    *,
    engine: str = "auto",
    timeout: Optional[int] = None,
    auto_provision: bool = False,
    capture_pcap: bool = False,
) -> Dict[str, Any]:
    """Auto-detect OS & CPU architecture and route to the appropriate local or cloud sandbox."""
    profile = detect_execution_profile(data, filename, cfg)
    chosen = engine.strip().lower() if engine else "auto"
    if profile.get("format") == "eml" and chosen in {"auto", "docker", "wine", "qemu", "email_bundle"}:
        report = detonate_email_bundle(
            data,
            filename,
            cfg,
            exec_engine="auto" if chosen in {"auto", "email_bundle"} else chosen,
            timeout=timeout,
            auto_provision=auto_provision,
            capture_pcap=capture_pcap,
        )
        report["detected_profile"] = profile
        return report

    if chosen == "auto":
        if not profile["supported_locally"]:
            raise ValueError(
                f"{profile['label']}. Local detonation does not support this format — choose Hybrid Analysis or Hatching Tria.ge."
            )
        chosen = str(profile["recommended_engine"])

    if chosen == "docker":
        report = detonate_docker(data, filename, timeout=timeout or 15, auto_provision=auto_provision, capture_pcap=capture_pcap)
    elif chosen == "wine":
        report = detonate_wine(data, filename, timeout=timeout or 25, auto_provision=auto_provision, capture_pcap=capture_pcap)
    elif chosen == "qemu":
        report = detonate_qemu(data, filename, cfg, timeout=timeout, capture_pcap=capture_pcap)
    elif chosen == "hybrid_analysis":
        report = submit_hybrid_analysis(data, filename, cfg)
    elif chosen == "hatching_triage":
        report = submit_hatching_triage(data, filename, cfg)
    else:
        raise ValueError(f"Unknown sandbox engine: {chosen}")

    report["detected_profile"] = profile
    return report


def _multipart_upload(url: str, headers: Dict[str, str], fields: Dict[str, str], file_field: str, filename: str, data: bytes, timeout: int = 25) -> Dict[str, Any]:
    boundary = f"----triagetool{uuid.uuid4().hex}"
    parts: List[bytes] = []
    for k, v in fields.items():
        parts.append(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode("utf-8"))
    parts.append(
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"{file_field}\"; filename=\"{filename}\"\r\nContent-Type: application/octet-stream\r\n\r\n".encode("utf-8")
        + data
        + b"\r\n"
    )
    parts.append(f"--{boundary}--\r\n".encode("utf-8"))
    body = b"".join(parts)
    req_headers = {
        "Content-Type": f"multipart/form-data; boundary={boundary}",
        "User-Agent": "Falcon Sandbox",
        **headers,
    }
    req = urllib.request.Request(url, data=body, headers=req_headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            raw_err = exc.read().decode("utf-8", errors="replace")
            parsed = json.loads(raw_err)
            if isinstance(parsed, dict):
                msg = parsed.get("message") or ""
                verr = parsed.get("validation_errors")
                detail = f"{msg} {json.dumps(verr)}" if verr else (msg or raw_err[:240])
            else:
                detail = raw_err[:240]
        except Exception:
            detail = str(exc)
        raise RuntimeError(f"HTTP {exc.code}: {detail}") from exc


def _pick_hybrid_environment(key: str, want_linux: bool, timeout: int = 8) -> str:
    """Query Hybrid Analysis `/api/v2/system/environments` so environment_id never goes stale."""
    try:
        req = urllib.request.Request(
            "https://hybrid-analysis.com/api/v2/system/environments",
            headers={"api-key": key, "Accept": "application/json", "User-Agent": "Falcon Sandbox"},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            envs = json.loads(resp.read().decode("utf-8", errors="replace"))
        if isinstance(envs, list) and envs:
            target_os = "linux" if want_linux else "windows"
            # Prefer matching OS with 64-bit architecture
            matching = [
                e for e in envs
                if isinstance(e, dict) and target_os in str(e.get("description", "")).lower()
            ]
            if matching:
                preferred = [e for e in matching if "64" in str(e.get("description", ""))] or matching
                return str(preferred[0].get("id"))
            return str(envs[0].get("id"))
    except Exception:
        pass
    return "310" if want_linux else "160"


def submit_hybrid_analysis(data: bytes, filename: str, cfg: RuntimeConfig) -> Dict[str, Any]:
    """Opt-in manual file submission to Hybrid Analysis free cloud sandbox (`/api/v2/submit/file`)."""
    key = (cfg.hybrid_analysis_api_key or "").strip()
    if not key:
        raise ValueError("Hybrid Analysis API key is not configured (add HYBRID_ANALYSIS_API_KEY in API Keys).")
    want_linux = data.startswith(b"\x7fELF") or filename.lower().endswith((".sh", ".bash"))
    env_id = _pick_hybrid_environment(key, want_linux, timeout=cfg.http_timeout)
    resp = _multipart_upload(
        "https://hybrid-analysis.com/api/v2/submit/file",
        headers={"api-key": key, "Accept": "application/json"},
        fields={
            "environment_id": env_id,
            "comment": "triagetool manual sandbox submission",
        },
        file_field="file",
        filename=filename,
        data=data,
    )
    sha256 = resp.get("sha256") or ""
    job_id = resp.get("job_id") or resp.get("id") or ""
    report_url = (
        f"https://hybrid-analysis.com/sample/{sha256}/{job_id}" if (sha256 and job_id)
        else (f"https://hybrid-analysis.com/sample/{sha256}" if sha256 else "https://hybrid-analysis.com/")
    )
    report: Dict[str, Any] = {
        "engine": "hybrid_analysis",
        "job_id": job_id,
        "submission_id": resp.get("submission_id"),
        "environment_id": env_id,
        "sha256": sha256,
        "state": "IN_QUEUE",
        "ready": False,
        "verdict": resp.get("verdict") or "queued",
        "threat_score": resp.get("threat_score"),
        "report_url": report_url,
        "summary": f"Submitted to Hybrid Analysis VM (env {env_id}, job {job_id}). Cloud detonation takes ~1–2 min — click 'Fetch Sandbox Report' to pull full behavioral evidence.",
    }
    # If Hybrid Analysis already has a finished report for this job_id, pull it immediately
    if job_id:
        try:
            fetched = fetch_hybrid_analysis_report(job_id, cfg, sha256=sha256, report_url=report_url)
            if fetched.get("ready"):
                return fetched
        except Exception:
            pass
    return report


def _ha_get(path: str, key: str, timeout: int = 10) -> Any:
    req = urllib.request.Request(
        f"https://hybrid-analysis.com/api/v2/{path.lstrip('/')}",
        headers={"api-key": key, "Accept": "application/json", "User-Agent": "Falcon Sandbox"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")[:240]
        raise RuntimeError(f"HTTP {exc.code}: {raw}") from exc


def fetch_hybrid_analysis_report(job_id: str, cfg: RuntimeConfig, *, sha256: str = "", report_url: str = "") -> Dict[str, Any]:
    """Poll Hybrid Analysis job state and fetch full behavioral summary once finished."""
    key = (cfg.hybrid_analysis_api_key or "").strip()
    if not key:
        raise ValueError("Hybrid Analysis API key is not configured.")
    state_resp = _ha_get(f"report/{job_id}/state", key, timeout=cfg.http_timeout + 5)
    state = str(state_resp.get("state") or "UNKNOWN").upper()
    if state != "SUCCESS":
        err_msg = state_resp.get("error") or state_resp.get("related_reports") or ""
        summary = (
            f"Hybrid Analysis reported ERROR: {err_msg}" if state == "ERROR"
            else f"Hybrid Analysis VM status: {state}. Wait ~20–30s and click 'Fetch Sandbox Report' again."
        )
        return {
            "engine": "hybrid_analysis",
            "job_id": job_id,
            "sha256": sha256,
            "state": state,
            "ready": False,
            "verdict": state.lower(),
            "report_url": report_url or (f"https://hybrid-analysis.com/sample/{sha256}/{job_id}" if sha256 else "https://hybrid-analysis.com/"),
            "summary": summary,
        }

    s = _ha_get(f"report/{job_id}/summary", key, timeout=cfg.http_timeout + 8)
    sigs = [
        f"[{x.get('threat_level_human', 'info')}] {x.get('name')}"
        for x in (s.get("signatures") or [])
        if isinstance(x, dict) and x.get("name")
    ][:12]
    procs = [
        str(p.get("name") or p.get("normalized_path") or p)
        for p in (s.get("processes") or [])
        if p
    ][:12]
    domains = [str(d) for d in (s.get("domains") or [])][:12]
    hosts = [str(h) for h in (s.get("hosts") or [])][:12]

    mitre_by_id: Dict[str, Dict[str, str]] = {}
    for m in (s.get("mitre_attcks") or []):
        if not isinstance(m, dict) or not m.get("attck_id"):
            continue
        tid = str(m["attck_id"]).strip()
        if tid not in mitre_by_id:
            mitre_by_id[tid] = {
                "id": tid,
                "name": str(m.get("technique") or tid),
                "tactic": str(m.get("tactic") or ""),
                "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/",
                "source": "hybrid_analysis",
            }
    mitre_items = sorted(mitre_by_id.values(), key=lambda x: x["id"])[:16]

    sha = s.get("sha256") or sha256
    rurl = report_url or (f"https://hybrid-analysis.com/sample/{sha}/{job_id}" if sha else "https://hybrid-analysis.com/")
    verdict = str(s.get("verdict") or "unknown")
    tscore = s.get("threat_score")
    tlevel = s.get("threat_level")
    av_detect = s.get("av_detect")
    vx = s.get("vx_family") or ""
    tags = [str(t) for t in (s.get("classification_tags") or [])][:8]
    risk_assessment = {
        "verdict": verdict,
        "threat_score": tscore,
        "threat_level": tlevel,
        "av_detect": av_detect,
        "vx_family": vx,
        "classification_tags": tags,
        "total_signatures": s.get("total_signatures", len(sigs)),
        "total_processes": s.get("total_processes", len(procs)),
        "total_network_connections": s.get("total_network_connections"),
    }
    return {
        "engine": "hybrid_analysis",
        "job_id": job_id,
        "sha256": sha,
        "state": "SUCCESS",
        "ready": True,
        "verdict": verdict,
        "threat_score": tscore,
        "av_detect": av_detect,
        "vx_family": vx,
        "risk_assessment": risk_assessment,
        "signatures": sigs,
        "processes": procs,
        "domains": domains,
        "hosts": hosts,
        "mitre_attcks": mitre_items,
        "report_url": rurl,
        "summary": f"Hybrid Analysis Risk Assessment: {verdict.upper()} (score {tscore}/100" + (f", AV {av_detect}%" if av_detect is not None else "") + (f", family {vx}" if vx else "") + f") — {len(mitre_items)} MITRE ATT&CK technique(s), {len(sigs)} signature(s).",
    }


def fetch_hatching_triage_report(sample_id: str, cfg: RuntimeConfig) -> Dict[str, Any]:
    """Fetch Hatching Tria.ge overview report once detonation finishes."""
    key = (cfg.triage_api_key or "").strip()
    if not key:
        raise ValueError("Hatching Tria.ge API key is not configured.")
    req = urllib.request.Request(
        f"https://tria.ge/api/v0/samples/{sample_id}/overview.json",
        headers={"Authorization": f"Bearer {key}", "User-Agent": "triagetool/0.1"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=cfg.http_timeout + 8) as resp:
            d = json.loads(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {
                "engine": "hatching_triage",
                "sample_id": sample_id,
                "state": "IN_PROGRESS",
                "ready": False,
                "verdict": "in_progress",
                "report_url": f"https://tria.ge/{sample_id}",
                "summary": "Hatching Tria.ge is still detonating this sample. Wait ~20–30s and click 'Fetch Sandbox Report' again.",
            }
        raise RuntimeError(f"HTTP {exc.code}: {exc.read().decode('utf-8', 'replace')[:200]}") from exc

    sample = d.get("sample") or {}
    score = sample.get("score")
    sigs = [str(s.get("name")) for s in (d.get("signatures") or []) if isinstance(s, dict) and s.get("name")][:12]
    tags = [str(t) for t in (sample.get("tags") or [])][:10]
    verdict = "malicious" if (isinstance(score, (int, float)) and score >= 7) else ("suspicious" if (isinstance(score, (int, float)) and score >= 4) else "benign")
    return {
        "engine": "hatching_triage",
        "sample_id": sample_id,
        "state": "SUCCESS",
        "ready": True,
        "verdict": verdict,
        "threat_score": int(score * 10) if isinstance(score, (int, float)) else None,
        "signatures": sigs,
        "tags": tags,
        "report_url": f"https://tria.ge/{sample_id}",
        "summary": f"Hatching Tria.ge complete: score={score}/10, verdict={verdict} ({len(sigs)} signature(s)).",
    }


def submit_hatching_triage(data: bytes, filename: str, cfg: RuntimeConfig) -> Dict[str, Any]:
    """Opt-in manual file submission to Hatching Tria.ge free public cloud sandbox."""
    key = (cfg.triage_api_key or "").strip()
    if not key:
        raise ValueError("Hatching Tria.ge API key is not configured (add TRIAGE_API_KEY in API Keys).")
    resp = _multipart_upload(
        "https://tria.ge/api/v0/samples",
        headers={"Authorization": f"Bearer {key}"},
        fields={"_json": json.dumps({"kind": "file", "interactive": False})},
        file_field="file",
        filename=filename,
        data=data,
    )
    sid = resp.get("id") or ""
    return {
        "engine": "hatching_triage",
        "sample_id": sid,
        "status": resp.get("status") or "submitted",
        "report_url": f"https://tria.ge/{sid}" if sid else "https://tria.ge/",
        "summary": f"Hatching Tria.ge sample {sid} submitted for Windows/Linux detonation.",
    }


def signals_from_sandbox(report: Dict[str, Any], artifact_id: str, artifact_type: str) -> List[Signal]:
    """Convert observed sandbox behaviors into scored deterministic signals."""
    sigs: List[Signal] = []
    engine = str(report.get("engine") or "sandbox_docker")
    prefix = artifact_id[:12]

    if engine in {"sandbox_docker", "sandbox_wine", "sandbox_qemu", "sandbox_email_bundle"}:
        # Include any malicious TIP signals discovered while unpacking/checking .eml attachments & URLs
        for idx, ts in enumerate((report.get("tip_signals") or [])[:15]):
            if ts.get("direction") == "malicious":
                sigs.append(
                    Signal(
                        signal_id=str(ts.get("signal_id") or f"{prefix}:eml_tip_{idx}"),
                        category=str(ts.get("category") or "reputation"),
                        source=str(ts.get("source") or "threat_intel"),
                        title=str(ts.get("title") or "TIP Hit During Email Detonation"),
                        description=str(ts.get("description") or ""),
                        severity=float(ts.get("severity") or 0.75),
                        weight=float(ts.get("weight") or category_weight(artifact_type, "reputation")),
                        reliability=float(ts.get("reliability") or 0.88),
                        direction="malicious",
                        evidence_ref=str(ts.get("evidence_ref") or "sandbox:email_tip"),
                        metadata=dict(ts.get("metadata") or {}),
                    )
                )
        fn = report.get("fakenet") or {}
        if fn.get("http_requests"):
            reqs = fn["http_requests"]
            sample_urls = [f"{r.get('method', 'GET')} {r.get('proto', 'http')}://{r.get('host', '')}{r.get('uri', '/')}" for r in reqs[:3]]
            has_post = any(str(r.get("method", "")).upper() in {"POST", "PUT"} for r in reqs)
            sigs.append(
                Signal(
                    signal_id=f"{prefix}:sb_fakenet_http",
                    category="behavioral",
                    source=engine,
                    title=f"Sandbox FakeNet: Captured {len(reqs)} HTTP/HTTPS Request(s){' (incl. POST/Exfil)' if has_post else ''}",
                    description=f"Intercepted in zero-egress simulator: {'; '.join(sample_urls)}",
                    severity=0.84 if has_post else 0.78,
                    weight=category_weight(artifact_type, "behavioral"),
                    reliability=0.92,
                    direction="malicious",
                    evidence_ref="sandbox:fakenet:http",
                )
            )
        if fn.get("dns_queries"):
            qnames = sorted({q.get("qname", "") for q in fn["dns_queries"] if q.get("qname")})
            if qnames:
                sigs.append(
                    Signal(
                        signal_id=f"{prefix}:sb_fakenet_dns",
                        category="behavioral",
                        source=engine,
                        title=f"Sandbox FakeNet: Resolved {len(qnames)} Domain(s)",
                        description=f"Simulated DNS answered queries for: {', '.join(qnames[:5])}",
                        severity=0.72,
                        weight=category_weight(artifact_type, "behavioral"),
                        reliability=0.90,
                        direction="malicious",
                        evidence_ref="sandbox:fakenet:dns",
                    )
                )
        raw_proto_hits = (
            len(fn.get("raw_beacons") or [])
            + len(fn.get("irc_sessions") or [])
            + len(fn.get("smtp_sessions") or [])
            + len(fn.get("ftp_sessions") or [])
        )
        if raw_proto_hits:
            dsts = [
                x.get("orig_dst", "")
                for x in (
                    (fn.get("raw_beacons") or [])
                    + (fn.get("irc_sessions") or [])
                    + (fn.get("smtp_sessions") or [])
                    + (fn.get("ftp_sessions") or [])
                )
                if x.get("orig_dst")
            ]
            sigs.append(
                Signal(
                    signal_id=f"{prefix}:sb_fakenet_c2",
                    category="behavioral",
                    source=engine,
                    title=f"Sandbox FakeNet: Captured {raw_proto_hits} Raw C2 / Protocol Session(s)",
                    description=f"Intercepted non-HTTP C2/protocol traffic to: {', '.join(dsts[:5])}",
                    severity=0.85,
                    weight=category_weight(artifact_type, "behavioral"),
                    reliability=0.92,
                    direction="malicious",
                    evidence_ref="sandbox:fakenet:c2",
                )
            )
        if report.get("network_attempts") and not (fn.get("http_requests") or fn.get("dns_queries") or raw_proto_hits):
            sigs.append(
                Signal(
                    signal_id=f"{prefix}:sb_net_attempt",
                    category="behavioral",
                    source=engine,
                    title=f"Sandbox: Attempted Network Activity ({len(report['network_attempts'])})",
                    description=f"Blocked by networkless isolation: {', '.join(report['network_attempts'][:4])}",
                    severity=0.78,
                    weight=category_weight(artifact_type, "behavioral"),
                    reliability=0.90,
                    direction="malicious",
                    evidence_ref="sandbox:network",
                )
            )
        if report.get("registry_keys"):
            sigs.append(
                Signal(
                    signal_id=f"{prefix}:sb_reg_persist",
                    category="behavioral",
                    source=engine,
                    title=f"Sandbox: Registry Persistence Access ({len(report['registry_keys'])})",
                    description=f"Accessed persistence registry paths: {', '.join(report['registry_keys'][:3])}",
                    severity=0.80,
                    weight=category_weight(artifact_type, "behavioral"),
                    reliability=0.89,
                    direction="malicious",
                    evidence_ref="sandbox:registry",
                )
            )
        if report.get("suspicious_indicators"):
            sigs.append(
                Signal(
                    signal_id=f"{prefix}:sb_susp_behavior",
                    category="behavioral",
                    source=engine,
                    title=f"Sandbox: Suspicious Runtime Behavior ({', '.join(report['suspicious_indicators'][:3])})",
                    description="Detonation observed sensitive commands/paths during execution.",
                    severity=0.75,
                    weight=category_weight(artifact_type, "behavioral"),
                    reliability=0.88,
                    direction="malicious",
                    evidence_ref="sandbox:behavior",
                )
            )
        if report.get("timed_out"):
            sigs.append(
                Signal(
                    signal_id=f"{prefix}:sb_timeout",
                    category="anomaly",
                    source=engine,
                    title="Sandbox: Process Timed Out (Possible Sleep/Evasion or Loop)",
                    description="Sandbox execution was force-terminated after hitting the detonation timeout.",
                    severity=0.45,
                    weight=category_weight(artifact_type, "anomaly"),
                    reliability=0.72,
                    direction="malicious",
                    evidence_ref="sandbox:timeout",
                )
            )
        if not sigs and str(report.get("verdict") or "").lower() != "error":
            sigs.append(
                Signal(
                    signal_id=f"{prefix}:sb_clean_run",
                    category="behavioral",
                    source=engine,
                    title="Sandbox: No Suspicious Behavior Observed",
                    description=f"Exited with code {report.get('exit_code')} with zero network, registry, or suspicious exec attempts.",
                    severity=0.55,
                    weight=0.75,
                    reliability=0.84,
                    direction="benign",
                    evidence_ref="sandbox:clean",
                    metadata={"baseline_clean": True},
                )
            )
    else:
        verdict = str(report.get("verdict") or "").lower()
        tscore = report.get("threat_score")
        sigs_list = report.get("signatures") or []
        if verdict == "malicious" or (isinstance(tscore, (int, float)) and tscore >= 70):
            sigs.append(
                Signal(
                    signal_id=f"{prefix}:{engine}_mal",
                    category="behavioral",
                    source=engine,
                    title=f"Cloud Sandbox Verdict: Malicious ({engine}, score {tscore}/100)",
                    description=f"Observed {len(sigs_list)} behavioral signature(s). Report: {report.get('report_url', '')}",
                    severity=0.92,
                    weight=category_weight(artifact_type, "behavioral"),
                    reliability=0.92,
                    direction="malicious",
                    evidence_ref=str(report.get("report_url") or engine),
                    metadata={"engine_hits": 3},
                )
            )
        elif verdict == "suspicious" or (isinstance(tscore, (int, float)) and tscore >= 40):
            sigs.append(
                Signal(
                    signal_id=f"{prefix}:{engine}_susp",
                    category="behavioral",
                    source=engine,
                    title=f"Cloud Sandbox Verdict: Suspicious ({engine}, score {tscore}/100)",
                    description=f"Observed {len(sigs_list)} behavioral signature(s).",
                    severity=0.68,
                    weight=category_weight(artifact_type, "behavioral"),
                    reliability=0.86,
                    direction="malicious",
                    evidence_ref=str(report.get("report_url") or engine),
                )
            )
        elif report.get("ready") and verdict in {"no specific threat", "whitelisted", "benign"}:
            sigs.append(
                Signal(
                    signal_id=f"{prefix}:{engine}_clean",
                    category="behavioral",
                    source=engine,
                    title=f"Cloud Sandbox Clean ({engine}: {verdict})",
                    description=f"Detonation finished with threat score {tscore}/100 and no malicious behavior.",
                    severity=0.65,
                    weight=0.80,
                    reliability=0.88,
                    direction="benign",
                    evidence_ref=str(report.get("report_url") or engine),
                )
            )
    return sigs


def apply_sandbox_to_result_dict(result_dict: Dict[str, Any], report: Dict[str, Any], *, scoring_mode: str = "noisy_or") -> Dict[str, Any]:
    """Attach sandbox report to an existing result dict, append behavioral signals, and re-score."""
    updated = json.loads(json.dumps(result_dict))
    meta = updated.setdefault("metadata", {})
    meta["sandbox_report"] = report

    # Merge FakeNet runtime-discovered domains/IPs/URLs into artifact IOCs for Respond & Hunt + Attack Graph
    fn = report.get("fakenet") or {}
    if fn:
        cur_iocs = meta.setdefault("iocs", {})
        if fn.get("contacted_domains"):
            cur_iocs["domains"] = sorted(set(cur_iocs.get("domains") or []) | set(fn["contacted_domains"]))[:30]
        if fn.get("contacted_ips"):
            cur_iocs["ips"] = sorted(set(cur_iocs.get("ips") or []) | set(fn["contacted_ips"]))[:30]
        fn_urls = [
            f"{r.get('proto', 'http')}://{r.get('host', '')}{r.get('uri', '/')}"
            for r in (fn.get("http_requests") or [])
            if r.get("host")
        ]
        if fn_urls:
            cur_iocs["urls"] = sorted(set(cur_iocs.get("urls") or []) | set(fn_urls))[:30]

    new_sigs = signals_from_sandbox(report, str(updated.get("artifact_id", "")), str(updated.get("artifact_type", "unknown")))
    existing_objs: List[Signal] = [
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
        for s in (updated.get("signals") or [])
    ]
    existing_ids = {s.signal_id for s in existing_objs}
    for ns in new_sigs:
        if ns.signal_id not in existing_ids:
            existing_objs.append(ns)

    engine = str(report.get("engine") or "sandbox_docker")
    att = list(updated.get("analyzers_attempted") or [])
    succ = list(updated.get("analyzers_succeeded") or [])
    if engine not in att:
        att.append(engine)
    if engine not in succ:
        succ.append(engine)

    raw_risk = compute_risk_score(existing_objs, scoring_mode=scoring_mode)
    final_risk, guardrails = apply_guardrails(existing_objs, raw_risk, scoring_mode=scoring_mode)
    conf, cov, agr, mean_rel = compute_confidence(existing_objs, att, succ)

    updated["signals"] = [s.to_dict() for s in existing_objs]
    updated["analyzers_attempted"] = att
    updated["analyzers_succeeded"] = succ
    updated["own_risk_score"] = round(final_risk, 2)
    updated["risk_score"] = round(max(final_risk, float(updated.get("risk_score", 0.0)) if updated.get("driven_by_artifact_id") else final_risk), 2)
    updated["confidence"] = round(conf, 4)
    updated["own_confidence"] = round(conf, 4)
    updated["verdict"] = verdict_from_score(updated["risk_score"])
    updated["confidence_label"] = confidence_label(conf)
    updated["guardrails_triggered"] = guardrails
    updated["recommended_action"] = recommended_action(updated["risk_score"], conf, guardrails)
    updated["confidence_breakdown"] = {
        "coverage": round(cov, 4),
        "agreement": round(agr, 4),
        "mean_reliability": round(mean_rel, 4),
    }
    return updated
