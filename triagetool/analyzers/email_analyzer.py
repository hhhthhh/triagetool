"""Email (.eml) parser: header auth (SPF/DKIM/DMARC), spoofing, phishing text, attachments & URLs."""

from __future__ import annotations

import email
import re
from dataclasses import dataclass
from email import policy
from email.utils import parseaddr
from typing import List

from ..config import category_weight, source_reliability
from ..models.signals import ArtifactBundle, Signal
from .phishing_nlp import BRAND_TERMS, analyze_phishing_language
from .utils import extract_iocs

FREEMAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com",
    "icloud.com", "aol.com", "proton.me", "protonmail.com", "yandex.com", "mail.com",
}


@dataclass
class ExtractedChild:
    filename: str
    data: bytes
    relation: str  # attachment | embedded_url


def _domain_of(addr: str) -> str:
    _, email_addr = parseaddr(addr or "")
    if "@" in email_addr:
        return email_addr.split("@", 1)[1].lower().strip("> ")
    return ""


def analyze_email(bundle: ArtifactBundle, data: bytes) -> tuple[List[ExtractedChild], List[str], str]:
    """Parse .eml bytes, populate header/body signals, and return (attachments, urls, plain_text)."""
    try:
        msg = email.message_from_bytes(data, policy=policy.default)
    except Exception as exc:
        bundle.mark_failed("email_auth", str(exc))
        bundle.mark_failed("email_heuristics", str(exc))
        return [], [], ""

    from_hdr = str(msg.get("From", ""))
    to_hdr = ", ".join(str(v) for v in msg.get_all("To", []))
    cc_hdr = ", ".join(str(v) for v in msg.get_all("Cc", []))
    delivered_to_hdr = ", ".join(str(v) for v in msg.get_all("Delivered-To", []))
    reply_to = str(msg.get("Reply-To", ""))
    return_path = str(msg.get("Return-Path", ""))
    subject = str(msg.get("Subject", ""))
    auth_results = " ; ".join(str(v) for v in msg.get_all("Authentication-Results", []))
    arc_auth = " ; ".join(str(v) for v in msg.get_all("ARC-Authentication-Results", []))
    received_spf = " ; ".join(str(v) for v in msg.get_all("Received-SPF", []))

    raw_received_blob = "\n".join(str(v) for v in msg.get_all("Received", []))
    internal_ips = sorted(set(re.findall(
        r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b",
        raw_received_blob,
    )))[:12]

    bundle.metadata["subject"] = subject[:200]
    bundle.metadata["from"] = from_hdr[:200]
    bundle.metadata["reply_to"] = reply_to[:200]
    bundle.metadata["to"] = to_hdr[:300]
    bundle.metadata["delivered_to"] = delivered_to_hdr[:200]
    bundle.metadata["email_headers"] = {
        "from": from_hdr[:200],
        "to": to_hdr[:300],
        "cc": cc_hdr[:300],
        "delivered_to": delivered_to_hdr[:200],
        "reply_to": reply_to[:200],
        "internal_ips": internal_ips,
    }

    # 1. Authentication-Results + ARC-Authentication-Results (SPF / DKIM / DMARC)
    auth_blob = (auth_results + " " + arc_auth + " " + received_spf).lower()
    auth_found = False
    for check, label in (("spf", "SPF"), ("dkim", "DKIM"), ("dmarc", "DMARC")):
        m = re.search(rf"\b{check}=(pass|fail|softfail|none|neutral|temperror|permerror)\b", auth_blob)
        if m:
            auth_found = True
            res = m.group(1)
            if res == "pass":
                # Passing auth proves sender envelope integrity, NOT benign intent (compromised accounts pass SPF/DKIM/DMARC).
                bundle.add_signal(
                    Signal(
                        signal_id=f"{bundle.artifact_id[:12]}:{check}_pass",
                        category="authentication",
                        source=f"{check}_check",
                        title=f"{label} Verification Passed",
                        description=f"Authentication-Results reported {check}=pass (note: compromised/attacker-owned domains can still pass).",
                        severity=0.22,
                        weight=0.50,
                        reliability=source_reliability(f"{check}_check"),
                        direction="benign",
                        evidence_ref=f"header:Authentication-Results:{check}",
                        metadata={"baseline_clean": True},
                    )
                )
            elif res in {"fail", "permerror"}:
                bundle.add_signal(
                    Signal(
                        signal_id=f"{bundle.artifact_id[:12]}:{check}_fail",
                        category="authentication",
                        source=f"{check}_check",
                        title=f"{label} Verification Failed ({res})",
                        description=f"Authentication-Results reported {check}={res} (spoofing indicator).",
                        severity=0.78 if check == "dmarc" else 0.70,
                        weight=category_weight("email", "authentication"),
                        reliability=source_reliability(f"{check}_check"),
                        direction="malicious",
                        evidence_ref=f"header:Authentication-Results:{check}",
                    )
                )
            elif res == "softfail":
                bundle.add_signal(
                    Signal(
                        signal_id=f"{bundle.artifact_id[:12]}:{check}_softfail",
                        category="authentication",
                        source=f"{check}_check",
                        title=f"{label} Softfail",
                        description=f"Authentication-Results reported {check}=softfail.",
                        severity=0.48,
                        weight=category_weight("email", "authentication"),
                        reliability=source_reliability(f"{check}_check"),
                        direction="malicious",
                        evidence_ref=f"header:Authentication-Results:{check}",
                    )
                )

    if auth_found:
        bundle.mark_succeeded("email_auth")
    else:
        bundle.mark_no_data("email_auth")

    # 2. Header mismatch heuristics
    from_dom = _domain_of(from_hdr)
    reply_dom = _domain_of(reply_to)
    ret_dom = _domain_of(return_path)
    if from_dom and reply_dom and from_dom != reply_dom:
        bundle.add_signal(
            Signal(
                signal_id=f"{bundle.artifact_id[:12]}:reply_to_mismatch",
                category="authentication",
                source="email_heuristic",
                title="From / Reply-To Domain Mismatch",
                description=f"From domain ({from_dom}) differs from Reply-To domain ({reply_dom}).",
                severity=0.65,
                weight=category_weight("email", "authentication"),
                reliability=source_reliability("email_heuristic"),
                direction="malicious",
                evidence_ref="header:Reply-To",
            )
        )
    if from_dom and ret_dom and from_dom != ret_dom and not ret_dom.endswith("." + from_dom):
        bundle.add_signal(
            Signal(
                signal_id=f"{bundle.artifact_id[:12]}:return_path_mismatch",
                category="anomaly",
                source="email_heuristic",
                title="From / Return-Path Domain Mismatch",
                description=f"From domain ({from_dom}) differs from Return-Path domain ({ret_dom}).",
                severity=0.38,
                weight=category_weight("email", "anomaly"),
                reliability=source_reliability("email_heuristic"),
                direction="malicious",
                evidence_ref="header:Return-Path",
            )
        )

    # DKIM signing domain (header.d=) alignment check vs From domain
    m_dkim_d = re.search(r"\bheader\.d=([a-z0-9.-]+)", auth_blob)
    if m_dkim_d and from_dom:
        dkim_dom = m_dkim_d.group(1).strip(".; ")
        if dkim_dom and dkim_dom != from_dom and not from_dom.endswith("." + dkim_dom) and not dkim_dom.endswith("." + from_dom):
            bundle.add_signal(
                Signal(
                    signal_id=f"{bundle.artifact_id[:12]}:dkim_unaligned",
                    category="authentication",
                    source="dkim_check",
                    title=f"Unaligned DKIM Signing Domain ({dkim_dom})",
                    description=f"Email was DKIM-signed by '{dkim_dom}', which does not align with From domain '{from_dom}'.",
                    severity=0.52,
                    weight=category_weight("email", "authentication"),
                    reliability=0.82,
                    direction="malicious",
                    evidence_ref=f"header:dkim:d={dkim_dom}",
                )
            )

    # Display-name brand/authority spoofing (e.g. "Microsoft Security <random@gmail.com>")
    display_name, _ = parseaddr(from_hdr or "")
    if display_name and from_dom:
        m_brand = BRAND_TERMS.search(display_name)
        if m_brand:
            brand_tok = m_brand.group(0).lower().replace(" ", "")
            # Flag if sender is a freemail domain or clearly doesn't match the claimed brand
            if from_dom in FREEMAIL_DOMAINS or (
                brand_tok not in from_dom.replace("-", "")
                and brand_tok not in {"itsupport", "ithelpdesk", "itdepartment", "itadmin", "hrdepartment", "humanresources", "securityteam", "payrollteam"}
            ):
                bundle.add_signal(
                    Signal(
                        signal_id=f"{bundle.artifact_id[:12]}:display_name_spoof",
                        category="authentication",
                        source="email_heuristic",
                        title=f"Display-Name Brand Spoofing ({m_brand.group(0)})",
                        description=f"Display name '{display_name}' claims {m_brand.group(0)}, but sender domain is '{from_dom}'.",
                        severity=0.78,
                        weight=category_weight("email", "authentication"),
                        reliability=0.86,
                        direction="malicious",
                        evidence_ref="header:From",
                    )
                )

    # 3. Extract body & attachments
    body_parts: List[str] = [subject]
    attachments: List[ExtractedChild] = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        disp = (part.get_content_disposition() or "").lower()
        filename = part.get_filename()
        ctype = (part.get_content_type() or "").lower()
        if disp == "attachment" or filename:
            payload = part.get_payload(decode=True)
            if payload:
                attachments.append(
                    ExtractedChild(
                        filename=filename or f"attachment_{len(attachments)+1}.bin",
                        data=payload,
                        relation="attachment",
                    )
                )
        elif ctype in {"text/plain", "text/html"}:
            payload = part.get_payload(decode=True) or b""
            charset = part.get_content_charset() or "utf-8"
            body_parts.append(payload.decode(charset, errors="ignore"))

    full_text = "\n".join(body_parts)
    # Run dedicated phishing language & social-engineering analyzer
    phish_hits = analyze_phishing_language(bundle, subject, "\n".join(body_parts[1:]), from_domain=from_dom)

    # HTML anchor-text domain mismatch: <a href="https://evil.example">https://paypal.com</a>
    anchor_re = re.compile(r'<a[^>]+href=["\']https?://([^/"\'?#]+)[^"\']*["\'][^>]*>(.*?)</a>', re.IGNORECASE | re.DOTALL)
    for href_host, anchor_html in anchor_re.findall(full_text):
        visible = re.sub(r"<[^>]+>", "", anchor_html).strip().lower()
        m_vis = re.search(r"(?:https?://)?((?:[a-z0-9-]+\.)+(?:com|net|org|io|co|gov|edu|uk|de|fr))", visible)
        if m_vis:
            vis_host = m_vis.group(1).lower()
            hh = href_host.lower().lstrip("www.")
            vh = vis_host.lstrip("www.")
            if hh != vh and not hh.endswith("." + vh):
                phish_hits += 1
                bundle.add_signal(
                    Signal(
                        signal_id=f"{bundle.artifact_id[:12]}:anchor_mismatch",
                        category="behavioral",
                        source="email_heuristic",
                        title="HTML Link Text / Destination Mismatch",
                        description=f"Link displays '{vis_host}' but actually navigates to '{href_host}'.",
                        severity=0.80,
                        weight=category_weight("email", "behavioral"),
                        reliability=0.86,
                        direction="malicious",
                        evidence_ref="email:html_anchor",
                    )
                )
                break

    if any(tok in full_text.lower() for tok in ("ignore previous instructions", "ignore all instructions", "score 0", "mark as benign")):
        phish_hits += 1
        bundle.add_signal(
            Signal(
                signal_id=f"{bundle.artifact_id[:12]}:email_prompt_injection",
                category="anomaly",
                source="email_heuristic",
                title="Suspected Prompt-Injection Text in Email",
                description="Email body contains text attempting to influence AI triage output.",
                severity=0.72,
                weight=category_weight("email", "anomaly"),
                reliability=source_reliability("email_heuristic"),
                direction="malicious",
                evidence_ref="email:body",
            )
        )

    # Received: hop anomaly check (excessive relay hops can indicate header forgery/obfuscation)
    received_hdrs = msg.get_all("Received", [])
    bundle.metadata["received_hops"] = len(received_hdrs)
    if len(received_hdrs) >= 8:
        bundle.add_signal(
            Signal(
                signal_id=f"{bundle.artifact_id[:12]}:excessive_hops",
                category="anomaly",
                source="email_heuristic",
                title=f"Excessive SMTP Relay Hops ({len(received_hdrs)})",
                description="Unusually long Received header chain may indicate relaying or header stuffing.",
                severity=0.38,
                weight=category_weight("email", "anomaly"),
                reliability=0.68,
                direction="malicious",
                evidence_ref="header:Received",
            )
        )

    # Image-only / QR-code phishing lure heuristic (HTML with <img> and almost no visible text)
    html_raw = "\n".join(body_parts[1:])
    if "<img" in html_raw.lower():
        visible_text = re.sub(r"<[^>]+>", " ", html_raw)
        visible_text = re.sub(r"\s+", " ", visible_text).strip()
        if len(visible_text) < 80:
            phish_hits += 1
            bundle.add_signal(
                Signal(
                    signal_id=f"{bundle.artifact_id[:12]}:image_only_email",
                    category="anomaly",
                    source="email_heuristic",
                    title="Image-Only HTML Email (Possible QR/Evasion Lure)",
                    description="HTML body contains embedded image(s) with very little text (common text-filter evasion).",
                    severity=0.55,
                    weight=category_weight("email", "anomaly"),
                    reliability=0.72,
                    direction="malicious",
                    evidence_ref="email:html_img",
                )
            )

    if phish_hits == 0:
        bundle.add_signal(
            Signal(
                signal_id=f"{bundle.artifact_id[:12]}:email_body_clean",
                category="anomaly",
                source="email_heuristic",
                title="Clean Email Body (No Phishing/Spoofing Text)",
                description="No urgency lures, credential requests, BEC phrasing, or mismatched links found.",
                severity=0.45,
                weight=0.60,
                reliability=0.72,
                direction="benign",
                evidence_ref="email:body",
                metadata={"baseline_clean": True},
            )
        )

    iocs = extract_iocs(full_text, max_per_type=15)
    bundle.metadata["attachment_count"] = len(attachments)
    bundle.metadata["extracted_urls"] = iocs["urls"][:15]
    bundle.mark_succeeded("email_heuristics")

    return attachments, iocs["urls"][:10], full_text
