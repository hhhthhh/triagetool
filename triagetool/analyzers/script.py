"""Static heuristics for scripts, URLs, domains, and IOC extraction."""

from __future__ import annotations

import base64
import ipaddress
import re
from urllib.parse import urlparse

from ..config import category_weight, source_reliability
from ..models.signals import ArtifactBundle, Signal
from .signatures import BUILTIN_RULES

LONG_B64_RE = re.compile(r"[A-Za-z0-9+/]{48,}={0,2}")
HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}")
PERSISTENCE_RE = re.compile(
    r"(?i)(?:schtasks\s+/create|currentversion\\run|crontab\s+-|systemctl\s+enable|launchagents|startup\\)"
)
HIDDEN_HTML_RE = re.compile(
    r"(?i)(?:<iframe[^>]+(?:display\s*:\s*none|width\s*=\s*['\"]?0|height\s*=\s*['\"]?0)|<meta[^>]+http-equiv\s*=\s*['\"]?refresh)"
)
SUSPICIOUS_TLDS = {".tk", ".ml", ".ga", ".cf", ".gq", ".zip", ".mov", ".top", ".xyz", ".click", ".buzz", ".rest"}
PHISHING_URL_KEYWORDS = (
    "login", "signin", "verify", "secure", "account", "update", "billing",
    "password", "webmail", "office365", "microsoft", "paypal", "invoice", "auth",
)


def _try_decode_base64_blobs(blobs: list[str]) -> list[str]:
    decoded: list[str] = []
    for b in blobs[:8]:
        padded = b + ("=" * ((4 - len(b) % 4) % 4))
        try:
            raw = base64.b64decode(padded, validate=False)
            if len(raw) < 16:
                continue
            # Handle both UTF-8 and UTF-16LE (PowerShell -EncodedCommand!)
            txt = raw.decode("utf-16le", errors="ignore") if b"\x00" in raw[:40] else raw.decode("utf-8", errors="ignore")
            printable = sum(1 for ch in txt if 32 <= ord(ch) <= 126 or ch in "\r\n\t")
            if txt and (printable / max(1, len(txt))) > 0.72:
                decoded.append(txt[:2000])
        except Exception:
            continue
    return decoded


def analyze_script_content(bundle: ArtifactBundle, text: str) -> str:
    """Deeply analyze script/HTML content including base64 payload deobfuscation.

    Returns any decoded payload text so downstream IOC extraction can inspect it too.
    """
    if not text or len(text.strip()) < 8:
        bundle.mark_no_data("script_analysis")
        return ""

    low = text.lower()
    hits = 0

    b64_hits = LONG_B64_RE.findall(text)
    decoded_blobs = _try_decode_base64_blobs(b64_hits)
    decoded_joined = "\n".join(decoded_blobs)

    if b64_hits:
        hits += 1
        bundle.add_signal(
            Signal(
                signal_id=f"{bundle.artifact_id[:12]}:b64_blob",
                category="static_analysis",
                source="static_script",
                title="Long Base64-Encoded Blob(s) Found",
                description=f"Detected {len(b64_hits)} base64-like string(s) (decoded {len(decoded_blobs)} readable payload(s)).",
                severity=min(0.82, 0.50 + 0.10 * len(b64_hits)),
                weight=category_weight(bundle.artifact_type, "static_analysis"),
                reliability=source_reliability("static_script"),
                direction="malicious",
                evidence_ref="script:base64",
            )
        )
        # Re-scan decoded base64 content with built-in malware rules!
        if decoded_joined:
            dec_bytes = decoded_joined.encode("utf-8", errors="ignore")
            for rule in BUILTIN_RULES:
                if rule.pattern.search(dec_bytes):
                    hits += 1
                    bundle.add_signal(
                        Signal(
                            signal_id=f"{bundle.artifact_id[:12]}:b64_decoded:{rule.rule_id}",
                            category="behavioral",
                            source="static_script",
                            title=f"Decoded Base64 Payload Matched: {rule.title}",
                            description="Malicious indicator was hidden inside a base64-encoded string.",
                            severity=min(0.95, rule.severity + 0.05),
                            weight=category_weight(bundle.artifact_type, "behavioral"),
                            reliability=0.90,
                            direction="malicious",
                            evidence_ref=f"decoded_b64:{rule.rule_id}",
                        )
                    )

    hex_hits = HEX_ESCAPE_RE.findall(text)
    if hex_hits:
        hits += 1
        bundle.add_signal(
            Signal(
                signal_id=f"{bundle.artifact_id[:12]}:hex_obfuscation",
                category="static_analysis",
                source="static_script",
                title="Hex-Escaped String Obfuscation",
                description=f"Detected {len(hex_hits)} long hex-escaped sequence(s).",
                severity=0.68,
                weight=category_weight(bundle.artifact_type, "static_analysis"),
                reliability=source_reliability("static_script"),
                direction="malicious",
                evidence_ref="script:hex_escape",
            )
        )

    if PERSISTENCE_RE.search(text):
        hits += 1
        bundle.add_signal(
            Signal(
                signal_id=f"{bundle.artifact_id[:12]}:persistence",
                category="behavioral",
                source="static_script",
                title="Persistence Mechanism Referenced",
                description="Script references scheduled tasks, registry Run keys, cron, systemd, or startup folders.",
                severity=0.72,
                weight=category_weight(bundle.artifact_type, "behavioral"),
                reliability=0.80,
                direction="malicious",
                evidence_ref="script:persistence",
            )
        )

    if HIDDEN_HTML_RE.search(text):
        hits += 1
        bundle.add_signal(
            Signal(
                signal_id=f"{bundle.artifact_id[:12]}:hidden_html",
                category="anomaly",
                source="static_script",
                title="Hidden Iframe / Auto-Redirect HTML",
                description="Detected invisible iframe or meta-refresh redirect.",
                severity=0.65,
                weight=category_weight(bundle.artifact_type, "anomaly"),
                reliability=0.78,
                direction="malicious",
                evidence_ref="html:redirect",
            )
        )

    lines = text.splitlines()
    if lines:
        max_len = max(len(ln) for ln in lines)
        if max_len >= 1000 and len(lines) <= 20:
            hits += 1
            bundle.add_signal(
                Signal(
                    signal_id=f"{bundle.artifact_id[:12]}:single_line_obfuscation",
                    category="anomaly",
                    source="static_script",
                    title="Heavily Packed / Single-Line Script",
                    description=f"Max line length is {max_len} chars across {len(lines)} lines.",
                    severity=0.55,
                    weight=category_weight(bundle.artifact_type, "anomaly"),
                    reliability=source_reliability("static_script"),
                    direction="malicious",
                    evidence_ref="script:line_length",
                )
            )

    if any(tok in low for tok in ("ignore previous instructions", "ignore all instructions", "score 0", "mark as benign")):
        hits += 1
        bundle.add_signal(
            Signal(
                signal_id=f"{bundle.artifact_id[:12]}:prompt_injection_attempt",
                category="anomaly",
                source="static_script",
                title="Suspected Prompt-Injection Text in Artifact",
                description="Artifact contains phrases attempting to manipulate AI triage scoring.",
                severity=0.72,
                weight=category_weight(bundle.artifact_type, "anomaly"),
                reliability=source_reliability("static_script"),
                direction="malicious",
                evidence_ref="script:prompt_injection",
            )
        )

    # Emit benign baseline signal when deep script inspection finds clean, readable code
    if hits == 0:
        bundle.add_signal(
            Signal(
                signal_id=f"{bundle.artifact_id[:12]}:script_clean",
                category="static_analysis",
                source="static_script",
                title="Clean Script Structure (No Obfuscation/Persistence)",
                description="No base64 payloads, hex escapes, persistence primitives, or hidden HTML detected.",
                severity=0.60,
                weight=0.75,
                reliability=0.78,
                direction="benign",
                evidence_ref="script:static_clean",
                metadata={"baseline_clean": True},
            )
        )

    bundle.mark_succeeded("script_analysis")
    return decoded_joined


def analyze_url_or_domain(bundle: ArtifactBundle, target: str) -> None:
    """Heuristic analysis for URLs and domain names."""
    is_url = target.lower().startswith(("http://", "https://"))
    parsed = urlparse(target if is_url else f"https://{target}")
    host = (parsed.hostname or target).lower().strip(".")
    if not host:
        bundle.mark_no_data("url_heuristics")
        return

    bundle.metadata["hostname"] = host
    if is_url:
        bundle.metadata["scheme"] = parsed.scheme
        if parsed.scheme == "http":
            bundle.add_signal(
                Signal(
                    signal_id=f"{bundle.artifact_id[:12]}:insecure_http",
                    category="anomaly",
                    source="url_heuristic",
                    title="Unencrypted HTTP URL",
                    description="URL uses plain HTTP instead of HTTPS.",
                    severity=0.25,
                    weight=category_weight(bundle.artifact_type, "anomaly"),
                    reliability=source_reliability("url_heuristic"),
                    direction="malicious",
                    evidence_ref="url:scheme",
                )
            )
        if "@" in parsed.netloc:
            bundle.add_signal(
                Signal(
                    signal_id=f"{bundle.artifact_id[:12]}:url_userinfo",
                    category="static_analysis",
                    source="url_heuristic",
                    title="URL Contains '@' Userinfo Trick",
                    description="Embedded userinfo can disguise the true destination host.",
                    severity=0.78,
                    weight=category_weight(bundle.artifact_type, "static_analysis"),
                    reliability=source_reliability("url_heuristic"),
                    direction="malicious",
                    evidence_ref="url:netloc",
                )
            )

    # IP literal URL host
    try:
        ipaddress.ip_address(host)
        bundle.add_signal(
            Signal(
                signal_id=f"{bundle.artifact_id[:12]}:url_ip_literal",
                category="anomaly",
                source="url_heuristic",
                title="Direct IP Address Used as Host",
                description=f"URL points directly to IP {host} instead of a domain name.",
                severity=0.62,
                weight=category_weight(bundle.artifact_type, "anomaly"),
                reliability=source_reliability("url_heuristic"),
                direction="malicious",
                evidence_ref=f"host:{host}",
            )
        )
    except ValueError:
        pass

    # Suspicious TLD
    for tld in SUSPICIOUS_TLDS:
        if host.endswith(tld):
            bundle.add_signal(
                Signal(
                    signal_id=f"{bundle.artifact_id[:12]}:suspicious_tld",
                    category="anomaly",
                    source="url_heuristic",
                    title=f"Abused/High-Risk TLD ({tld})",
                    description=f"Domain ends with '{tld}', frequently used in disposable phishing/malware campaigns.",
                    severity=0.45,
                    weight=category_weight(bundle.artifact_type, "anomaly"),
                    reliability=source_reliability("url_heuristic"),
                    direction="malicious",
                    evidence_ref=f"tld:{tld}",
                )
            )
            break

    # Punycode / excessive subdomains / phishing keywords
    if "xn--" in host:
        bundle.add_signal(
            Signal(
                signal_id=f"{bundle.artifact_id[:12]}:punycode",
                category="static_analysis",
                source="url_heuristic",
                title="Punycode (IDN Homograph Risk) Domain",
                description="Domain uses xn-- encoding, which can visually impersonate trusted brands.",
                severity=0.70,
                weight=category_weight(bundle.artifact_type, "static_analysis"),
                reliability=source_reliability("url_heuristic"),
                direction="malicious",
                evidence_ref=f"host:{host}",
            )
        )

    full_low = target.lower()
    kw_hits = [kw for kw in PHISHING_URL_KEYWORDS if kw in full_low]
    if len(kw_hits) >= 2:
        url_hits = 1
        bundle.add_signal(
            Signal(
                signal_id=f"{bundle.artifact_id[:12]}:phish_url_keywords",
                category="anomaly",
                source="url_heuristic",
                title="Multiple Credential/Phishing Keywords in URL",
                description=f"URL contains suspicious terms: {', '.join(kw_hits[:6])}.",
                severity=min(0.75, 0.40 + 0.08 * len(kw_hits)),
                weight=category_weight(bundle.artifact_type, "anomaly"),
                reliability=source_reliability("url_heuristic"),
                direction="malicious",
                evidence_ref="url:keywords",
            )
        )

    # Emit clean baseline signal when no URL/domain heuristics triggered
    if not any(s.direction == "malicious" and s.source == "url_heuristic" for s in bundle.signals):
        bundle.add_signal(
            Signal(
                signal_id=f"{bundle.artifact_id[:12]}:url_clean",
                category="static_analysis",
                source="url_heuristic",
                title="Clean URL/Domain Structure",
                description="No suspicious TLD, IP literal, punycode, userinfo trick, or phishing keywords detected.",
                severity=0.50 if (not is_url or parsed.scheme == "https") else 0.30,
                weight=0.65,
                reliability=0.72,
                direction="benign",
                evidence_ref=f"host:{host}",
                metadata={"baseline_clean": True},
            )
        )

    bundle.mark_succeeded("url_heuristics")
