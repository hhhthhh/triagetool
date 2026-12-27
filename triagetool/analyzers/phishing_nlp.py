"""Deterministic phishing language & social-engineering analyzer (no LLM required).

Evaluates emails across 10 independent linguistic/psychological manipulation
dimensions and emits both per-dimension explainable signals and a composite
multi-cue synergy signal when an email combines classic phishing tactics.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Pattern, Tuple

from ..config import category_weight
from ..models.signals import ArtifactBundle, Signal


@dataclass(frozen=True)
class CueRule:
    cue_id: str
    title: str
    patterns: Tuple[Pattern[str], ...]
    severity: float
    category: str = "semantic_ai"  # Semantic/language risk category
    description: str = ""


CUE_RULES: List[CueRule] = [
    CueRule(
        cue_id="generic_salutation",
        title="Generic / Impersonal Salutation",
        patterns=(
            re.compile(r"(?i)\bdear\s+(?:valued\s+)?(?:customer|user|client|member|account\s+holder|subscriber|employee|sir\s*/\s*madam|friend)\b"),
            re.compile(r"(?i)\bhello\s+(?:user|customer|valued\s+member|account\s+holder)\b"),
        ),
        severity=0.42,
        category="anomaly",
        description="Uses mass-targeted generic greeting instead of recipient's name.",
    ),
    CueRule(
        cue_id="urgency",
        title="Urgency / Artificial Deadline Language",
        patterns=(
            re.compile(r"(?i)\b(?:urgent(?:ly)?|immediate\s+action|action\s+(?:required|needed)|time[- ]sensitive|as\s+soon\s+as\s+possible)\b"),
            re.compile(r"(?i)\b(?:within\s+\d+\s*(?:hour|hr|day|minute|min)s?|today\s+only|expires?\s+(?:soon|today|tonight|in\s+\d+)|final\s+(?:notice|warning|reminder)|last\s+chance)\b"),
            re.compile(r"(?i)\b(?:failure\s+to\s+(?:verify|confirm|respond|act|comply)|avoid\s+(?:suspension|deactivation|termination|account\s+closure|loss))\b"),
        ),
        severity=0.58,
        category="anomaly",
        description="Pressures the recipient to act quickly without verifying.",
    ),
    CueRule(
        cue_id="fear_threat",
        title="Fear / Account Threat Language",
        patterns=(
            re.compile(r"(?i)\b(?:account\s+(?:has\s+been|will\s+be|is)\s+(?:suspended|locked|disabled|deactivated|restricted|closed|compromised|terminated|on\s+hold))\b"),
            re.compile(r"(?i)\b(?:unauthorized\s+(?:access|login|sign[- ]?in|activity|transaction|attempt)|unusual\s+(?:activity|sign[- ]?in|login)|suspicious\s+(?:activity|login|sign[- ]?in))\b"),
            re.compile(r"(?i)\b(?:security\s+(?:alert|warning|breach|violation|notice)|compromised|permanently\s+(?:deleted|locked|closed)|legal\s+action)\b"),
        ),
        severity=0.68,
        category="behavioral",
        description="Uses threat of lockout, breach, or penalty to trigger panic.",
    ),
    CueRule(
        cue_id="credential_harvest",
        title="Credential / Sensitive Data Request",
        patterns=(
            re.compile(r"(?i)\b(?:verify|confirm|validate|re-?verify|authenticate|update|re-?enter|reset)\s+(?:your\s+)?(?:account|identity|email|mailbox|password|login|credentials?|billing|payment|card|bank|details?|information|info|profile)\b"),
            re.compile(r"(?i)\b(?:mailbox\s+(?:is\s+)?(?:almost\s+)?full|storage\s+(?:quota|limit)\s+(?:exceeded|reached|full)|keep\s+(?:your\s+)?current\s+password)\b"),
            re.compile(r"(?i)\b(?:social\s+security|\bssn\b|routing\s+number|bank\s+account\s+number|credit\s+card\s+number|\bcvv\b|one[- ]time\s+(?:code|password|passcode)|\botp\b|seed\s+phrase|recovery\s+phrase)\b"),
            re.compile(r"(?i)\b(?:sign\s+in|log\s*in)\s+(?:below|here|now|immediately|to\s+(?:verify|confirm|avoid|restore|view|claim|review))\b"),
        ),
        severity=0.78,
        category="behavioral",
        description="Requests credentials, identity verification, or sensitive personal data.",
    ),
    CueRule(
        cue_id="financial_bec",
        title="Financial / Payment / BEC Lure",
        patterns=(
            re.compile(r"(?i)\b(?:wire\s+transfer|bank\s+transfer|ach\s+transfer|gift\s+cards?|itunes\s+cards?|apple\s+cards?|google\s+play\s+cards?|bitcoin|crypto(?:currency)?\s+wallet)\b"),
            re.compile(r"(?i)\b(?:overdue\s+(?:invoice|payment|balance)|unpaid\s+invoice|attached\s+invoice|payment\s+(?:failed|declined|pending|due|rejected)|remittance|past\s+due)\b"),
            re.compile(r"(?i)\b(?:tax\s+(?:refund|rebate|return)|claim\s+your\s+(?:prize|reward|refund|package|funds?)|direct\s+deposit\s+change|update\s+payroll|you\s+have\s+won)\b"),
        ),
        severity=0.68,
        category="behavioral",
        description="Contains financial lure, invoice pressure, or gift-card/wire BEC phrasing.",
    ),
    CueRule(
        cue_id="cta_manipulation",
        title="Manipulative Call-to-Action (CTA)",
        patterns=(
            re.compile(r"(?i)\b(?:click|tap|press|follow)\s+(?:the\s+)?(?:link\s+)?(?:here|below|now|this\s+link|to\s+(?:verify|confirm|update|review|unlock|download|sign\s+in|claim|cancel|restore))\b"),
            re.compile(r"(?i)\b(?:open|download|view|review)\s+the\s+attached\b"),
            re.compile(r"(?i)\b(?:enable\s+(?:content|editing|macros)|scan\s+the\s+qr\s+code|reply\s+(?:immediately|asap|with\s+your\s+(?:password|code|details|number)))\b"),
        ),
        severity=0.62,
        category="behavioral",
        description="Directs user to click a link, open an attachment, enable macros, or scan a QR code.",
    ),
    CueRule(
        cue_id="bec_secrecy",
        title="Secrecy / Urgent Favor / Channel-Switch (BEC)",
        patterns=(
            re.compile(r"(?i)\b(?:keep\s+this\s+(?:confidential|private|between\s+us|quiet)|do\s+not\s+(?:tell|mention|share|discuss|call)|discreet(?:ly)?)\b"),
            re.compile(r"(?i)\b(?:are\s+you\s+(?:available|free|at\s+your\s+desk|busy)\s+(?:right\s+now|at\s+the\s+moment)?|(?:quick|urgent)\s+favor|i(?:'m|\s+am)\s+in\s+a\s+meeting)\b"),
            re.compile(r"(?i)\b(?:send\s+me\s+your\s+(?:cell|mobile|phone)\s*(?:number)?|text\s+me\s+(?:at|on)|reach\s+me\s+on\s+whatsapp)\b"),
        ),
        severity=0.72,
        category="behavioral",
        description="Classic Business Email Compromise (BEC) secrecy, urgency, or off-channel request.",
    ),
    CueRule(
        cue_id="lure_delivery_doc",
        title="Package / Voicemail / Shared-Document Lure",
        patterns=(
            re.compile(r"(?i)\b(?:delivery\s+(?:attempt\s+)?failed|package\s+(?:is\s+)?(?:on\s+hold|delayed|pending|waiting)|customs\s+(?:fee|duty|clearance)|missed\s+delivery)\b"),
            re.compile(r"(?i)\b(?:new\s+voicemail|missed\s+call|audio\s+message\s+(?:received|attached)|voicemail\s+notification)\b"),
            re.compile(r"(?i)\b(?:shared\s+a\s+(?:document|file|folder|spreadsheet)\s+with\s+you|encrypted\s+message|secure\s+message|review\s+and\s+sign|e-?signature\s+required)\b"),
        ),
        severity=0.58,
        category="anomaly",
        description="Uses common phishing pretext (package delivery, voicemail, shared doc, or secure message).",
    ),
    CueRule(
        cue_id="awkward_phrasing",
        title="Suspicious / Non-Idiomatic Phishing Phrasing",
        patterns=(
            re.compile(r"(?i)\bkindly\s+(?:verify|confirm|update|click|review|remit|revert|send|provide|open|log\s*in|sign\s*in|reset)\b"),
            re.compile(r"(?i)\b(?:do\s+the\s+needful|your\s+esteemed|congratulations!?\s+you\s+(?:have\s+)?won|dear\s+beneficiary|unclaimed\s+funds?)\b"),
        ),
        severity=0.52,
        category="anomaly",
        description="Contains phrasing frequently seen in mass-produced phishing templates.",
    ),
]

BRAND_TERMS = re.compile(
    r"(?i)\b(?:microsoft|office\s*365|outlook|onedrive|sharepoint|google|gmail|apple|icloud|amazon|paypal|netflix|docusign|dropbox|zoom|slack|fedex|ups|usps|dhl|irs|chase|wells\s+fargo|bank\s+of\s+america|citibank|it\s+(?:support|helpdesk|department|admin)|hr\s+department|human\s+resources|security\s+team|payroll\s+team)\b"
)


def analyze_phishing_language(
    bundle: ArtifactBundle,
    subject: str,
    body_text: str,
    from_domain: str = "",
) -> int:
    """Analyze email subject & body for phishing/social-engineering language cues.

    Returns the number of distinct phishing cues detected.
    """
    text = f"{subject}\n{body_text}".strip()
    if not text:
        bundle.mark_no_data("phishing_language")
        return 0

    matched_cues: List[Tuple[str, str, List[str]]] = []

    for rule in CUE_RULES:
        hits: List[str] = []
        for pat in rule.patterns:
            m = pat.search(text)
            if m:
                snippet = re.sub(r"\s+", " ", m.group(0)).strip()[:60]
                if snippet.lower() not in {h.lower() for h in hits}:
                    hits.append(snippet)
        if hits:
            matched_cues.append((rule.cue_id, rule.title, hits))
            sev = min(0.95, rule.severity + 0.05 * max(0, len(hits) - 1))
            # Use source='phishing_language' (deterministic, NOT llm_reasoning!) so it isn't capped like an LLM
            bundle.add_signal(
                Signal(
                    signal_id=f"{bundle.artifact_id[:12]}:lang:{rule.cue_id}",
                    category="behavioral" if rule.category == "behavioral" else "anomaly",
                    source="phishing_language",
                    title=rule.title,
                    description=f"{rule.description} Matched: {', '.join(repr(h) for h in hits[:3])}",
                    severity=sev,
                    weight=category_weight("email", "behavioral" if rule.category == "behavioral" else "anomaly"),
                    reliability=0.84,
                    direction="malicious",
                    evidence_ref=f"lang:{rule.cue_id}",
                    metadata={"matches": hits[:5]},
                )
            )

    # Subject formatting anomalies (ALL-CAPS screaming or excessive punctuation)
    subj_words = [w for w in re.findall(r"[A-Za-z]{4,}", subject or "")]
    caps_words = [w for w in subj_words if w.isupper()]
    if (len(subj_words) >= 3 and len(caps_words) / len(subj_words) >= 0.5) or re.search(r"[!?]{2,}", subject or ""):
        matched_cues.append(("subject_formatting", "Aggressive Subject Formatting", [subject[:60]]))
        bundle.add_signal(
            Signal(
                signal_id=f"{bundle.artifact_id[:12]}:lang:subject_formatting",
                category="anomaly",
                source="phishing_language",
                title="Aggressive Subject Formatting (ALL-CAPS / Punctuation)",
                description=f"Subject uses alarmist formatting: {subject[:80]!r}",
                severity=0.45,
                weight=category_weight("email", "anomaly"),
                reliability=0.72,
                direction="malicious",
                evidence_ref="email:subject",
            )
        )

    # Brand/authority mention combined with at least one manipulation cue
    brand_hits = sorted({m.group(0).strip() for m in BRAND_TERMS.finditer(text)})
    if brand_hits and matched_cues:
        matched_ids = {c[0] for c in matched_cues}
        # Only escalate if it's paired with a real pressure/harvest/financial/lure cue
        if matched_ids & {"urgency", "fear_threat", "credential_harvest", "financial_bec", "cta_manipulation", "lure_delivery_doc", "bec_secrecy"}:
            bundle.add_signal(
                Signal(
                    signal_id=f"{bundle.artifact_id[:12]}:lang:brand_lure",
                    category="behavioral",
                    source="phishing_language",
                    title=f"Authority / Brand Impersonation Context ({brand_hits[0]})",
                    description=f"Email references {', '.join(brand_hits[:4])} alongside social-engineering cues (sender domain: {from_domain or 'unknown'}).",
                    severity=0.62,
                    weight=category_weight("email", "behavioral"),
                    reliability=0.80,
                    direction="malicious",
                    evidence_ref="lang:brand_context",
                )
            )

    # Composite multi-cue synergy signal (prevents SPF/DKIM/DMARC pass from burying obvious phishing!)
    num_cues = len(matched_cues)
    bundle.metadata["phishing_language_cues"] = [c[0] for c in matched_cues]
    if num_cues >= 2:
        comp_sev = min(0.98, 0.65 + 0.10 * (num_cues - 1))
        bundle.add_signal(
            Signal(
                signal_id=f"{bundle.artifact_id[:12]}:lang:composite",
                category="behavioral",
                source="phishing_language_composite",
                title=f"Multi-Cue Phishing Language Detected ({num_cues} tactics)",
                description=(
                    "Email combines multiple social-engineering tactics: "
                    + ", ".join(c[1] for c in matched_cues[:5])
                    + "."
                ),
                severity=comp_sev,
                weight=0.95,
                reliability=0.92,
                direction="malicious",
                evidence_ref="lang:composite",
                metadata={"cue_count": num_cues, "cues": [c[0] for c in matched_cues]},
            )
        )

    bundle.mark_succeeded("phishing_language")
    return num_cues
