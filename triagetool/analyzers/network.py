"""Optional pure-stdlib TLS certificate inspection for HTTPS URLs and domains."""

from __future__ import annotations

import ipaddress
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

from ..config import RuntimeConfig, category_weight
from ..models.signals import ArtifactBundle, Signal


def _is_blocked_host(host: str) -> bool:
    """Prevent SSRF/probing of loopback, private, link-local, or reserved hosts."""
    h = host.strip().lower().rstrip(".")
    if h in {"localhost", "localhost.localdomain", "ip6-localhost"} or h.endswith(".local"):
        return True
    try:
        ip = ipaddress.ip_address(h)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast
    except ValueError:
        pass
    try:
        for _fam, _type, _proto, _canon, sockaddr in socket.getaddrinfo(h, None, proto=socket.IPPROTO_TCP):
            ip = ipaddress.ip_address(sockaddr[0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                return True
    except OSError:
        return False
    return False


def inspect_tls(bundle: ArtifactBundle, target: str, cfg: RuntimeConfig) -> None:
    """Inspect peer TLS cert for expiry / issuer / self-signed status (requires --online)."""
    if not cfg.online:
        return
    is_url = target.lower().startswith(("http://", "https://"))
    parsed = urlparse(target if is_url else f"https://{target}")
    host = parsed.hostname or target
    if not host or _is_blocked_host(host):
        bundle.mark_no_data("tls_check")
        return

    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=min(3, cfg.http_timeout)) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
        if not cert:
            bundle.mark_no_data("tls_check")
            return
        not_after = cert.get("notAfter")
        issuer = dict(x[0] for x in cert.get("issuer", ()))
        issuer_org = issuer.get("organizationName") or issuer.get("commonName") or "unknown"
        bundle.metadata["tls_issuer"] = issuer_org
        bundle.metadata["tls_not_after"] = not_after

        if not_after:
            exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_left = (exp - datetime.now(timezone.utc)).days
            if days_left < 0:
                bundle.add_signal(
                    Signal(
                        signal_id=f"{bundle.artifact_id[:12]}:tls_expired",
                        category="authentication",
                        source="tls_check",
                        title="Expired TLS Certificate",
                        description=f"Certificate expired {-days_left} days ago.",
                        severity=0.65,
                        weight=category_weight(bundle.artifact_type, "authentication"),
                        reliability=0.88,
                        direction="malicious",
                        evidence_ref=f"tls:{host}",
                    )
                )
            else:
                bundle.add_signal(
                    Signal(
                        signal_id=f"{bundle.artifact_id[:12]}:tls_valid",
                        category="authentication",
                        source="tls_check",
                        title=f"Valid TLS Certificate ({issuer_org})",
                        description=f"Certificate valid for {days_left} more day(s).",
                        severity=0.45,
                        weight=category_weight(bundle.artifact_type, "authentication"),
                        reliability=0.82,
                        direction="benign",
                        evidence_ref=f"tls:{host}",
                    )
                )
        bundle.mark_succeeded("tls_check")
    except ssl.SSLCertVerificationError as exc:
        bundle.add_signal(
            Signal(
                signal_id=f"{bundle.artifact_id[:12]}:tls_invalid",
                category="authentication",
                source="tls_check",
                title="Invalid / Untrusted TLS Certificate",
                description=str(exc)[:200],
                severity=0.72,
                weight=category_weight(bundle.artifact_type, "authentication"),
                reliability=0.88,
                direction="malicious",
                evidence_ref=f"tls:{host}",
            )
        )
        bundle.mark_succeeded("tls_check")
    except Exception as exc:
        bundle.mark_failed("tls_check", str(exc))
