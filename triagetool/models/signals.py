"""Normalized signal schemas and scoring result models."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import threading
from typing import Any, Dict, List, Optional

SCHEMA_VERSION = "1.1"

VALID_ARTIFACT_TYPES = {
    "email", "binary", "script", "url", "domain", "ip", "hash", "archive", "document", "pcap", "command", "process", "file", "unknown"
}
VALID_CATEGORIES = {
    "reputation", "authentication", "static_analysis", "behavioral", "semantic_ai", "anomaly"
}
VALID_DIRECTIONS = {"malicious", "benign", "neutral"}
VALID_VERDICTS = {"BENIGN", "LOW_RISK", "SUSPICIOUS", "HIGH_RISK", "MALICIOUS"}


def _clamp01(value: float) -> float:
    return max(0.0, min(1.0, float(value)))


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Signal:
    """Single normalized evidence signal produced by any analyzer."""

    signal_id: str
    category: str
    source: str
    title: str
    description: str
    severity: float
    weight: float
    reliability: float
    direction: str
    evidence_ref: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.category not in VALID_CATEGORIES:
            self.category = "anomaly"
        if self.direction not in VALID_DIRECTIONS:
            self.direction = "neutral"
        self.severity = _clamp01(self.severity)
        self.weight = _clamp01(self.weight)
        self.reliability = _clamp01(self.reliability)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "signal_id": self.signal_id,
            "category": self.category,
            "source": self.source,
            "title": self.title,
            "description": self.description,
            "severity": round(self.severity, 4),
            "weight": round(self.weight, 4),
            "reliability": round(self.reliability, 4),
            "direction": self.direction,
            "evidence_ref": self.evidence_ref,
            "metadata": self.metadata,
        }


@dataclass
class ArtifactBundle:
    """Collected signals and analyzer outcomes for a single artifact node."""

    artifact_id: str
    artifact_type: str
    display_name: str = ""
    parent_id: Optional[str] = None
    relation: str = "root"  # root | attachment | extracted | embedded_url | linked_domain | linked_ip
    analyzers_attempted: List[str] = field(default_factory=list)
    analyzers_succeeded: List[str] = field(default_factory=list)
    analyzers_no_data: List[str] = field(default_factory=list)
    analyzers_failed: Dict[str, str] = field(default_factory=dict)
    signals: List[Signal] = field(default_factory=list)
    children: List["ArtifactBundle"] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if self.artifact_type not in VALID_ARTIFACT_TYPES:
            self.artifact_type = "unknown"
        if not self.display_name:
            self.display_name = self.artifact_id

    def add_signal(self, sig: Signal) -> None:
        with self._lock:
            self.signals.append(sig)

    def mark_attempted(self, analyzer: str) -> None:
        with self._lock:
            if analyzer not in self.analyzers_attempted:
                self.analyzers_attempted.append(analyzer)

    def mark_succeeded(self, analyzer: str) -> None:
        with self._lock:
            if analyzer not in self.analyzers_attempted:
                self.analyzers_attempted.append(analyzer)
            if analyzer not in self.analyzers_succeeded:
                self.analyzers_succeeded.append(analyzer)

    def mark_no_data(self, analyzer: str) -> None:
        with self._lock:
            if analyzer not in self.analyzers_attempted:
                self.analyzers_attempted.append(analyzer)
            if analyzer not in self.analyzers_no_data:
                self.analyzers_no_data.append(analyzer)

    def mark_failed(self, analyzer: str, error: str) -> None:
        with self._lock:
            if analyzer not in self.analyzers_attempted:
                self.analyzers_attempted.append(analyzer)
            self.analyzers_failed[analyzer] = error[:240]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "artifact_id": self.artifact_id,
            "artifact_type": self.artifact_type,
            "display_name": self.display_name,
            "parent_id": self.parent_id,
            "relation": self.relation,
            "analyzers_attempted": self.analyzers_attempted,
            "analyzers_succeeded": self.analyzers_succeeded,
            "analyzers_no_data": self.analyzers_no_data,
            "analyzers_failed": self.analyzers_failed,
            "signals": [s.to_dict() for s in self.signals],
            "metadata": self.metadata,
        }


@dataclass
class TriageResult:
    """Final two-axis triage result for an artifact and its nested children."""

    artifact_id: str
    artifact_type: str
    display_name: str
    relation: str
    risk_score: float
    own_risk_score: float
    confidence: float
    own_confidence: float
    verdict: str
    confidence_label: str
    recommended_action: str
    coverage: float
    agreement: float
    mean_reliability: float
    guardrails_triggered: List[str] = field(default_factory=list)
    driven_by_artifact_id: Optional[str] = None
    driven_by_display_name: Optional[str] = None
    top_contributors: List[Dict[str, Any]] = field(default_factory=list)
    signals: List[Signal] = field(default_factory=list)
    analyzers_attempted: List[str] = field(default_factory=list)
    analyzers_succeeded: List[str] = field(default_factory=list)
    analyzers_no_data: List[str] = field(default_factory=list)
    analyzers_failed: Dict[str, str] = field(default_factory=dict)
    children: List["TriageResult"] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    schema_version: str = SCHEMA_VERSION
    timestamp: str = field(default_factory=_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "timestamp": self.timestamp,
            "artifact_id": self.artifact_id,
            "artifact_type": self.artifact_type,
            "display_name": self.display_name,
            "relation": self.relation,
            "risk_score": round(self.risk_score, 2),
            "own_risk_score": round(self.own_risk_score, 2),
            "confidence": round(self.confidence, 4),
            "own_confidence": round(self.own_confidence, 4),
            "verdict": self.verdict,
            "confidence_label": self.confidence_label,
            "recommended_action": self.recommended_action,
            "confidence_breakdown": {
                "coverage": round(self.coverage, 4),
                "agreement": round(self.agreement, 4),
                "mean_reliability": round(self.mean_reliability, 4),
            },
            "guardrails_triggered": self.guardrails_triggered,
            "driven_by_artifact_id": self.driven_by_artifact_id,
            "driven_by_display_name": self.driven_by_display_name,
            "top_contributors": self.top_contributors,
            "analyzers_attempted": self.analyzers_attempted,
            "analyzers_succeeded": self.analyzers_succeeded,
            "analyzers_no_data": self.analyzers_no_data,
            "analyzers_failed": self.analyzers_failed,
            "signals": [s.to_dict() for s in self.signals],
            "metadata": self.metadata,
            "children": [c.to_dict() for c in self.children],
        }
