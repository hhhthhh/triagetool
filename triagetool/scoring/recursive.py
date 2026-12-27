"""Cycle-safe recursive parent-child artifact scoring."""

from __future__ import annotations

from typing import Optional, Set

from ..config import CHILD_ATTENUATION, DEFAULT_MAX_DEPTH, SCORING_MODE
from ..models.signals import ArtifactBundle, TriageResult
from .engine import confidence_label, recommended_action, score_bundle, verdict_from_score


def score_tree(
    root: ArtifactBundle,
    *,
    max_depth: int = DEFAULT_MAX_DEPTH,
    damp_single_signal: bool = True,
    scoring_mode: str = SCORING_MODE,
    _visited: Optional[Set[str]] = None,
    _depth: int = 0,
) -> TriageResult:
    """Score an artifact tree bottom-up, preventing cycles and excessive depth."""
    if _visited is None:
        _visited = set()

    result = score_bundle(root, damp_single_signal=damp_single_signal, scoring_mode=scoring_mode)
    next_visited = set(_visited)
    next_visited.add(root.artifact_id)

    if _depth >= max_depth:
        if root.children:
            result.guardrails_triggered.append("MAX_DEPTH_REACHED")
        return result

    scored_children = []
    for child in root.children:
        if child.artifact_id in next_visited:
            continue
        child_res = score_tree(
            child,
            max_depth=max_depth,
            damp_single_signal=damp_single_signal,
            scoring_mode=scoring_mode,
            _visited=next_visited,
            _depth=_depth + 1,
        )
        scored_children.append(child_res)

    result.children = scored_children

    # Roll up the highest attenuated child risk
    best_risk = result.own_risk_score
    best_driver: Optional[TriageResult] = None
    for child_res in scored_children:
        attenuation = CHILD_ATTENUATION.get(child_res.relation, 0.0)
        propagated = max(0.0, child_res.risk_score - attenuation)
        if propagated > best_risk:
            best_risk = propagated
            best_driver = child_res

    if best_driver is not None:
        result.risk_score = best_risk
        result.driven_by_artifact_id = best_driver.driven_by_artifact_id or best_driver.artifact_id
        result.driven_by_display_name = best_driver.driven_by_display_name or best_driver.display_name
        # Propagate confidence from the driving child so risk and confidence describe the same evidence
        result.confidence = best_driver.confidence
        result.confidence_label = confidence_label(result.confidence)
        result.verdict = verdict_from_score(result.risk_score)
        for g in best_driver.guardrails_triggered:
            if g not in result.guardrails_triggered:
                result.guardrails_triggered.append(g)
        result.recommended_action = recommended_action(
            result.risk_score, result.confidence, result.guardrails_triggered
        )

    return result
