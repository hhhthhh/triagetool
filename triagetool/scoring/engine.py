"""Two-axis risk and confidence scoring engine with deterministic guardrails."""

from __future__ import annotations

from typing import Dict, List, Tuple

from ..config import (
    ANALYZER_WEIGHTS,
    BAYESIAN_ALPHA,
    CATEGORY_MAX_EFFECTIVE_WEIGHT,
    CONF_WEIGHT_AGREEMENT,
    CONF_WEIGHT_COVERAGE,
    CONF_WEIGHT_RELIABILITY,
    CONFIDENCE_AGREEMENT_PRIOR,
    CORROBORATION_BONUS,
    KNOWN_GOOD_CEILING,
    LLM_MAX_DELTA,
    MALICIOUS_FLOOR,
    PRIOR_RISK_SCORE,
    SCORING_MODE,
)
from ..models.signals import ArtifactBundle, Signal, TriageResult


def _clamp(value: float, lo: float, hi: float) -> float:
    return max(lo, min(hi, value))


def _direction_sign(direction: str) -> float:
    if direction == "malicious":
        return 1.0
    if direction == "benign":
        return -1.0
    return 0.0


def verdict_from_score(score: float) -> str:
    if score < 2.0:
        return "BENIGN"
    if score < 4.0:
        return "LOW_RISK"
    if score < 7.0:
        return "SUSPICIOUS"
    if score < 9.0:
        return "HIGH_RISK"
    return "MALICIOUS"


def confidence_label(conf: float) -> str:
    if conf >= 0.80:
        return "HIGH"
    if conf >= 0.50:
        return "MEDIUM"
    return "LOW"


def recommended_action(score: float, conf: float, guardrails: List[str]) -> str:
    """Map (risk_score, confidence) to an operational triage action."""
    if "CONFLICT_MALICIOUS_VS_ALLOWLIST" in guardrails:
        return "MANUAL_REVIEW_URGENT"
    if score >= 9.0:
        return "BLOCK" if conf >= 0.50 else "QUARANTINE_AND_REVIEW"
    if score >= 7.0:
        return "QUARANTINE" if conf >= 0.60 else "MANUAL_REVIEW"
    if score >= 4.0:
        return "MANUAL_REVIEW" if conf < 0.80 else "INVESTIGATE"
    if score >= 2.0:
        return "ALLOW_WITH_MONITORING"
    return "ALLOW" if conf >= 0.50 else "MANUAL_REVIEW"


def _effective_signals(signals: List[Signal]) -> List[Signal]:
    """Ignore weak 'absence of finding' clean baselines when real malicious signals exist.

    Example: a malicious PowerShell script being 'ASCII text' with 'normal entropy'
    must never dilute a decoded DownloadString cradle or VBA macro finding.
    """
    has_malicious = any(s.direction == "malicious" for s in signals)
    if not has_malicious:
        return signals
    return [s for s in signals if not (s.direction == "benign" and s.metadata.get("baseline_clean"))]


def _evidence_key(sig: Signal) -> str:
    """Group correlated signals pointing to the same underlying finding."""
    t = sig.title.lower()
    if "javascript" in t and "pdf" in t:
        return f"{sig.direction}:pdf_js"
    if "double extension" in t:
        return f"{sig.direction}:double_ext"
    if "masquerad" in t or "extension mismatch" in t:
        return f"{sig.direction}:ext_mismatch"
    if "packer" in t or "upx" in t:
        return f"{sig.direction}:packer"
    if "prompt-injection" in t or "prompt injection" in t:
        return f"{sig.direction}:prompt_injection"
    if "macro" in t or "vba" in t:
        return f"{sig.direction}:office_macro"
    return f"{sig.direction}:{sig.source}:{sig.evidence_ref or sig.signal_id}"


def _deduplicate_and_cap(signals: List[Signal]) -> List[Tuple[Signal, float]]:
    """Return list of (representative_signal, capped_effective_weight).

    1. Deduplicates correlated signals across tools (keeps strongest + corroboration bonus).
    2. Caps total effective weight per category to prevent signal flooding.
    """
    groups: Dict[str, List[Signal]] = {}
    for sig in signals:
        if sig.direction == "neutral":
            continue
        groups.setdefault(_evidence_key(sig), []).append(sig)

    grouped: List[Tuple[Signal, float]] = []
    for _key, members in groups.items():
        best = max(members, key=lambda s: s.severity * s.weight * s.reliability)
        unique_sources = {m.source for m in members}
        bonus = CORROBORATION_BONUS * max(0, len(unique_sources) - 1)
        eff_w = best.weight * best.reliability * (1.0 + bonus)
        grouped.append((best, eff_w))

    # Apply per-category effective weight cap (proportional scaling when exceeded)
    cat_totals: Dict[str, float] = {}
    for sig, eff_w in grouped:
        cat_totals[sig.category] = cat_totals.get(sig.category, 0.0) + eff_w

    out: List[Tuple[Signal, float]] = []
    for sig, eff_w in grouped:
        cap = CATEGORY_MAX_EFFECTIVE_WEIGHT.get(sig.category, 2.5)
        total = cat_totals.get(sig.category, 0.0)
        if total > cap and total > 0.0:
            eff_w = eff_w * (cap / total)
        out.append((sig, eff_w))
    return out


def _compute_bayesian_linear(eff_signals: List[Signal], alpha: float, prior: float) -> float:
    weighted = _deduplicate_and_cap(eff_signals)
    num = 0.0
    den = alpha
    for sig, eff_w in weighted:
        d = _direction_sign(sig.direction)
        num += d * sig.severity * eff_w
        den += eff_w
    if den <= 0.0:
        return prior
    polarity = num / den
    return _clamp(prior + 5.5 * polarity, 0.0, 10.0)


def _compute_noisy_or(eff_signals: List[Signal], prior: float) -> float:
    """Noisy-OR accumulator avoiding score compression when multiple strong signals agree.

    Combines independent malicious evidence probabilistically:
      p_mal = 1 - prod(1 - s_i * eff_w_norm)
    and independent benign evidence similarly:
      p_ben = 1 - prod(1 - s_i * eff_w_norm)
    Then shifts cleanly from prior `4.5` toward `10.0` (malicious) or `0.0` (benign).
    """
    weighted = _deduplicate_and_cap(eff_signals)
    if not weighted:
        return prior
    no_mal = 1.0
    no_ben = 1.0
    for sig, eff_w in weighted:
        strength = _clamp(sig.severity * eff_w * 0.72, 0.0, 0.96)
        if sig.direction == "malicious":
            no_mal *= (1.0 - strength)
        elif sig.direction == "benign":
            no_ben *= (1.0 - strength)
    p_mal = 1.0 - no_mal
    p_ben = 1.0 - no_ben
    score = prior + (10.0 - prior) * p_mal - prior * p_ben
    return _clamp(score, 0.0, 10.0)


def _compute_raw_risk(
    signals: List[Signal],
    alpha: float = BAYESIAN_ALPHA,
    prior: float = PRIOR_RISK_SCORE,
    scoring_mode: str = SCORING_MODE,
) -> float:
    """Compute risk score mapped to [0.0, 10.0] using selected scoring mode."""
    eff_signals = _effective_signals(signals)
    if scoring_mode == "noisy_or":
        return _compute_noisy_or(eff_signals, prior)
    return _compute_bayesian_linear(eff_signals, alpha, prior)


def compute_risk_score(signals: List[Signal], *, scoring_mode: str = SCORING_MODE) -> float:
    """Public helper returning the un-guardrailed risk score."""
    return _compute_raw_risk(signals, scoring_mode=scoring_mode)


def _is_llm_signal(sig: Signal) -> bool:
    return sig.source == "llm_reasoning" or sig.category == "semantic_ai"


def apply_guardrails(
    signals: List[Signal], raw_risk: float, *, scoring_mode: str = SCORING_MODE
) -> Tuple[float, List[str]]:
    """Apply LLM influence cap first, then deterministic floor/ceiling overrides.

    Precedence:
      1. LLM influence cap (±LLM_MAX_DELTA relative to deterministic-only score)
      2. Confirmed malicious floor (>= 9.0)
      3. Known-good signed + allowlisted ceiling (<= 1.0)
      If both #2 and #3 trigger, malicious floor wins and conflict is flagged.
    """
    guardrails: List[str] = []

    det_signals = [s for s in signals if not _is_llm_signal(s)]
    llm_signals = [s for s in signals if _is_llm_signal(s)]

    score = raw_risk
    if llm_signals:
        det_risk = _compute_raw_risk(det_signals, scoring_mode=scoring_mode)
        delta = score - det_risk
        if abs(delta) > LLM_MAX_DELTA:
            score = _clamp(det_risk + (LLM_MAX_DELTA if delta > 0 else -LLM_MAX_DELTA), 0.0, 10.0)
            guardrails.append("LLM_INFLUENCE_CAPPED")

    # Detect confirmed malicious conditions
    has_ti_consensus = any(
        s.direction == "malicious"
        and (
            s.source == "threat_intel_consensus"
            or (
                s.source in {"virustotal", "malwarebazaar", "urlhaus", "abuseipdb", "threatfox", "misp", "hybrid_analysis", "hatching_triage"}
                and s.metadata.get("engine_hits", 0) >= 3
            )
        )
        for s in det_signals
    )
    has_verified_yara = any(
        s.direction == "malicious"
        and s.source == "yara_rule"
        and s.severity >= 0.80
        and s.reliability >= 0.85
        for s in det_signals
    )
    confirmed_malicious = has_ti_consensus or has_verified_yara

    # Detect known-good signed + allowlisted
    has_valid_sig = any(
        s.direction == "benign" and s.source == "authenticode_valid" and s.severity >= 0.70
        for s in det_signals
    )
    has_allowlist = any(
        s.direction == "benign" and s.source == "known_good_allowlist" and s.severity >= 0.70
        for s in det_signals
    )
    known_good = has_valid_sig and has_allowlist

    if confirmed_malicious and known_good:
        score = max(score, MALICIOUS_FLOOR)
        guardrails.append("CONFLICT_MALICIOUS_VS_ALLOWLIST")
        guardrails.append("CONFIRMED_MALICIOUS_FLOOR")
    elif confirmed_malicious:
        if score < MALICIOUS_FLOOR:
            guardrails.append("CONFIRMED_MALICIOUS_FLOOR")
        score = max(score, MALICIOUS_FLOOR)
    elif known_good:
        if score > KNOWN_GOOD_CEILING:
            guardrails.append("KNOWN_GOOD_CEILING")
        score = min(score, KNOWN_GOOD_CEILING)

    return _clamp(score, 0.0, 10.0), guardrails


def compute_confidence(
    signals: List[Signal],
    analyzers_attempted: List[str],
    analyzers_succeeded: List[str],
    *,
    damp_single_signal: bool = True,
) -> Tuple[float, float, float, float]:
    """Return (confidence, coverage, agreement, mean_reliability)."""
    # 1. Weighted analyzer coverage
    if analyzers_attempted:
        total_w = sum(ANALYZER_WEIGHTS.get(a, 1.0) for a in analyzers_attempted)
        succ_w = sum(ANALYZER_WEIGHTS.get(a, 1.0) for a in analyzers_succeeded)
        coverage = _clamp(succ_w / max(1e-9, total_w), 0.0, 1.0)
    else:
        coverage = 0.0

    # 2. Agreement (optionally damped by evidence volume so 1 weak signal != 1.0 agreement)
    eff_signals = _effective_signals(signals)
    mal_sum = 0.0
    ben_sum = 0.0
    rel_values: List[float] = []
    for sig in eff_signals:
        eff_w = sig.weight * sig.reliability
        if sig.direction == "malicious":
            mal_sum += sig.severity * eff_w
            rel_values.append(sig.reliability)
        elif sig.direction == "benign":
            ben_sum += sig.severity * eff_w
            rel_values.append(sig.reliability)

    total_mass = mal_sum + ben_sum
    if total_mass <= 0.0:
        agreement = 0.0
    else:
        raw_agreement = abs(mal_sum - ben_sum) / total_mass
        if damp_single_signal:
            volume_factor = total_mass / (total_mass + CONFIDENCE_AGREEMENT_PRIOR)
            agreement = raw_agreement * volume_factor
        else:
            agreement = raw_agreement

    # 3. Mean reliability of non-neutral signals
    if rel_values:
        mean_rel = sum(rel_values) / len(rel_values)
    else:
        mean_rel = 0.0

    conf = _clamp(
        CONF_WEIGHT_COVERAGE * coverage
        + CONF_WEIGHT_AGREEMENT * agreement
        + CONF_WEIGHT_RELIABILITY * mean_rel,
        0.0,
        1.0,
    )
    return conf, coverage, agreement, mean_rel


def top_contributors(signals: List[Signal], limit: int = 5) -> List[Dict[str, object]]:
    """Return the highest-impact non-neutral signals for explainability."""
    ranked = sorted(
        (s for s in signals if s.direction != "neutral"),
        key=lambda s: abs(_direction_sign(s.direction) * s.severity * s.weight * s.reliability),
        reverse=True,
    )
    out: List[Dict[str, object]] = []
    for sig in ranked[:limit]:
        impact = _direction_sign(sig.direction) * sig.severity * sig.weight * sig.reliability
        out.append({
            "signal_id": sig.signal_id,
            "source": sig.source,
            "title": sig.title,
            "direction": sig.direction,
            "impact": round(impact, 4),
            "evidence_ref": sig.evidence_ref,
        })
    return out


def score_bundle(
    bundle: ArtifactBundle,
    *,
    damp_single_signal: bool = True,
    scoring_mode: str = SCORING_MODE,
) -> TriageResult:
    """Score a single artifact bundle (without rolling up children)."""
    raw_risk = compute_risk_score(bundle.signals, scoring_mode=scoring_mode)
    final_risk, guardrails = apply_guardrails(bundle.signals, raw_risk, scoring_mode=scoring_mode)
    conf, cov, agr, mean_rel = compute_confidence(
        bundle.signals,
        bundle.analyzers_attempted,
        bundle.analyzers_succeeded,
        damp_single_signal=damp_single_signal,
    )
    verdict = verdict_from_score(final_risk)
    conf_lbl = confidence_label(conf)
    action = recommended_action(final_risk, conf, guardrails)

    meta = dict(bundle.metadata)
    meta["scoring_mode"] = scoring_mode
    if cov == 0.0 and not bundle.signals:
        meta["score_reason"] = "UNKNOWN_INSUFFICIENT_DATA"
    elif agr < 0.40 and len([s for s in bundle.signals if s.direction != "neutral"]) >= 2:
        meta["score_reason"] = "CONFLICTING_SIGNALS"

    return TriageResult(
        artifact_id=bundle.artifact_id,
        artifact_type=bundle.artifact_type,
        display_name=bundle.display_name,
        relation=bundle.relation,
        risk_score=final_risk,
        own_risk_score=final_risk,
        confidence=conf,
        own_confidence=conf,
        verdict=verdict,
        confidence_label=conf_lbl,
        recommended_action=action,
        coverage=cov,
        agreement=agr,
        mean_reliability=mean_rel,
        guardrails_triggered=guardrails,
        top_contributors=top_contributors(bundle.signals),
        signals=list(bundle.signals),
        analyzers_attempted=list(bundle.analyzers_attempted),
        analyzers_succeeded=list(bundle.analyzers_succeeded),
        analyzers_no_data=list(bundle.analyzers_no_data),
        analyzers_failed=dict(bundle.analyzers_failed),
        metadata=meta,
    )
