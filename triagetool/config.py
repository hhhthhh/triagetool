"""Central configuration for scoring weights, source reliability, and limits."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict

USER_CONFIG_PATH = Path(os.environ.get("TRIAGETOOL_CONFIG", Path.home() / ".config" / "triagetool" / "config.json"))


def load_user_config(path: Path = USER_CONFIG_PATH) -> Dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def save_user_config(updates: Dict[str, Any], path: Path = USER_CONFIG_PATH) -> Dict[str, Any]:
    """Persist API keys/settings to ~/.config/triagetool/config.json with 0600 perms."""
    current = load_user_config(path)
    allowed_keys = {
        "vt_api_key",
        "abusech_auth_key",
        "abuseipdb_api_key",
        "otx_api_key",
        "urlscan_api_key",
        "hybrid_analysis_api_key",
        "triage_api_key",
        "misp_url",
        "misp_api_key",
        "webhook_url",
        "llm_provider",
        "llm_base_url",
        "llm_api_key",
        "llm_model",
        "qemu_windows_image",
        "qemu_linux_image",
        "qemu_memory_mb",
        "qemu_timeout",
        "wazuh_ignored_rules",
    }
    for k, v in updates.items():
        if k not in allowed_keys:
            continue
        if v is None or str(v).strip() == "":
            current.pop(k, None)
        else:
            current[k] = str(v).strip()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(current, indent=2), encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return current

# Scoring model constants (from specification + improvements)
SCORING_MODE = "noisy_or"         # Default: superior separation (5.96 pts) & recall; overrideable to "bayesian_linear"
PRIOR_RISK_SCORE = 4.5            # Neutral anchor for unknown artifacts
BAYESIAN_ALPHA = 1.0              # Smoothing constant (balanced for sharper clean vs malicious separation)
LLM_MAX_DELTA = 2.5               # Max points LLM signals may shift deterministic risk score
MALICIOUS_FLOOR = 9.0             # Hard floor on confirmed malicious consensus / curated signature
KNOWN_GOOD_CEILING = 1.0          # Hard ceiling on valid signed + allowlisted artifact
CONFIDENCE_AGREEMENT_PRIOR = 1.0  # Weight damping for single-signal agreement inflation
CORROBORATION_BONUS = 0.10        # Extra weight factor per independent tool confirming same evidence

# Maximum total effective weight any single category can contribute (prevents signal flooding)
CATEGORY_MAX_EFFECTIVE_WEIGHT: Dict[str, float] = {
    "reputation": 2.5,
    "authentication": 2.0,
    "static_analysis": 2.2,
    "behavioral": 2.6,
    "semantic_ai": 1.2,
    "anomaly": 1.8,
}

# Optional external tuning override file
SCORING_WEIGHTS_PATH = Path(
    os.environ.get("TRIAGETOOL_SCORING_WEIGHTS", Path.home() / ".config" / "triagetool" / "scoring_weights.json")
)


_SCORING_OVERRIDES_CACHE: Dict[str, tuple[int, Dict[str, Any]]] = {}


def load_scoring_overrides(path: Path = SCORING_WEIGHTS_PATH) -> Dict[str, Any]:
    key = str(path)
    try:
        st = path.stat()
    except OSError:
        _SCORING_OVERRIDES_CACHE.pop(key, None)
        return {}
    cached = _SCORING_OVERRIDES_CACHE.get(key)
    if cached and cached[0] == st.st_mtime_ns:
        return cached[1]
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        out = data if isinstance(data, dict) else {}
        _SCORING_OVERRIDES_CACHE[key] = (st.st_mtime_ns, out)
        return out
    except (OSError, json.JSONDecodeError):
        return {}

# Confidence blend weights
CONF_WEIGHT_COVERAGE = 0.45
CONF_WEIGHT_AGREEMENT = 0.35
CONF_WEIGHT_RELIABILITY = 0.20

# Archive / recursion safety limits
DEFAULT_MAX_DEPTH = 4
DEFAULT_MAX_CHILDREN = 40
DEFAULT_MAX_MEMBER_BYTES = 25 * 1024 * 1024    # 25 MB per extracted file
DEFAULT_MAX_TOTAL_BYTES = 100 * 1024 * 1024    # 100 MB total per archive tree

# Default source reliabilities (0.0 - 1.0)
DEFAULT_SOURCE_RELIABILITY: Dict[str, float] = {
    "known_good_allowlist": 0.95,
    "authenticode_valid": 0.95,
    "threat_intel_consensus": 0.95,
    "virustotal": 0.92,
    "malwarebazaar": 0.92,
    "urlhaus": 0.90,
    "abuseipdb": 0.85,
    "yara_rule": 0.90,
    "builtin_signature": 0.82,
    "email_auth": 0.85,
    "spf_check": 0.85,
    "dkim_check": 0.85,
    "dmarc_check": 0.85,
    "phishing_language": 0.86,
    "phishing_language_composite": 0.92,
    "pe_analysis": 0.78,
    "elf_analysis": 0.75,
    "offline_forensics": 0.84,
    "wazuh_siem": 0.84,
    "magic_bytes": 0.80,
    "static_script": 0.78,
    "entropy": 0.72,
    "ioc_extraction": 0.70,
    "domain_age": 0.70,
    "url_heuristic": 0.72,
    "email_heuristic": 0.72,
    "archive_heuristic": 0.72,
    "llm_reasoning": 0.60,
}

# Category importance weights per artifact type (0.0 - 1.0)
ARTIFACT_CATEGORY_WEIGHTS: Dict[str, Dict[str, float]] = {
    "email": {
        "reputation": 0.90,
        "authentication": 0.90,
        "static_analysis": 0.75,
        "behavioral": 0.75,
        "semantic_ai": 0.65,
        "anomaly": 0.70,
    },
    "binary": {
        "reputation": 0.95,
        "authentication": 0.90,
        "static_analysis": 0.85,
        "behavioral": 0.90,
        "semantic_ai": 0.50,
        "anomaly": 0.75,
    },
    "script": {
        "reputation": 0.90,
        "authentication": 0.60,
        "static_analysis": 0.90,
        "behavioral": 0.90,
        "semantic_ai": 0.65,
        "anomaly": 0.75,
    },
    "url": {
        "reputation": 0.95,
        "authentication": 0.60,
        "static_analysis": 0.70,
        "behavioral": 0.80,
        "semantic_ai": 0.60,
        "anomaly": 0.75,
    },
    "domain": {
        "reputation": 0.95,
        "authentication": 0.70,
        "static_analysis": 0.60,
        "behavioral": 0.70,
        "semantic_ai": 0.50,
        "anomaly": 0.80,
    },
    "ip": {
        "reputation": 0.95,
        "authentication": 0.50,
        "static_analysis": 0.50,
        "behavioral": 0.75,
        "semantic_ai": 0.40,
        "anomaly": 0.70,
    },
    "hash": {
        "reputation": 1.00,
        "authentication": 0.80,
        "static_analysis": 0.60,
        "behavioral": 0.60,
        "semantic_ai": 0.40,
        "anomaly": 0.60,
    },
    "archive": {
        "reputation": 0.85,
        "authentication": 0.70,
        "static_analysis": 0.80,
        "behavioral": 0.80,
        "semantic_ai": 0.50,
        "anomaly": 0.80,
    },
    "document": {
        "reputation": 0.90,
        "authentication": 0.75,
        "static_analysis": 0.88,
        "behavioral": 0.92,
        "semantic_ai": 0.60,
        "anomaly": 0.78,
    },
    "pcap": {
        "reputation": 0.95,
        "authentication": 0.50,
        "static_analysis": 0.75,
        "behavioral": 0.92,
        "semantic_ai": 0.55,
        "anomaly": 0.80,
    },
    "command": {
        "reputation": 0.85,
        "authentication": 0.60,
        "static_analysis": 0.90,
        "behavioral": 0.95,
        "semantic_ai": 0.65,
        "anomaly": 0.80,
    },
    "file": {
        "reputation": 0.90,
        "authentication": 0.70,
        "static_analysis": 0.80,
        "behavioral": 0.85,
        "semantic_ai": 0.50,
        "anomaly": 0.80,
    },
}

# Analyzer importance weights for weighted coverage calculation
ANALYZER_WEIGHTS: Dict[str, float] = {
    "magic_bytes": 0.8,
    "signatures": 1.4,
    "entropy": 0.7,
    "pe_analysis": 1.1,
    "elf_analysis": 1.0,
    "script_analysis": 1.2,
    "document_analysis": 1.3,
    "email_auth": 1.3,
    "email_heuristics": 1.0,
    "phishing_language": 1.4,
    "archive_analysis": 0.9,
    "url_heuristics": 1.0,
    "ioc_extraction": 0.8,
    "tls_check": 0.9,
    "virustotal": 1.6,
    "malwarebazaar": 1.4,
    "urlhaus": 1.4,
    "threatfox": 1.4,
    "otx": 1.2,
    "urlscan": 1.1,
    "misp": 1.5,
    "sandbox_docker": 1.5,
    "sandbox_wine": 1.5,
    "sandbox_qemu": 1.6,
    "sandbox_email_bundle": 1.6,
    "pcap_analysis": 1.3,
    "offline_forensics": 1.2,
    "wazuh_siem": 1.3,
    "hybrid_analysis": 1.5,
    "hatching_triage": 1.5,
    "abuseipdb": 1.3,
    "rdap": 0.8,
    "llm_semantic": 0.8,
    "plugin_file": 0.7,
    "plugin_readelf": 1.1,
    "plugin_objdump": 1.0,
    "plugin_pdfinfo": 1.0,
    "plugin_pdftotext": 0.9,
    "plugin_clamscan": 1.5,
    "plugin_exiftool": 0.8,
    "plugin_dig": 0.8,
    "plugin_7z": 0.9,
    "plugin_whois": 0.8,
}

# Default attenuation when rolling child risk up into parent
CHILD_ATTENUATION: Dict[str, float] = {
    "attachment": 0.0,
    "extracted": 0.0,
    "payload": 0.0,
    "embedded_url": 0.5,
    "reference_url": 0.5,
    "linked_domain": 0.7,
    "linked_ip": 0.7,
}


_UNSET: Any = object()


@dataclass
class RuntimeConfig:
    """Runtime configuration populated from CLI flags and environment variables."""

    online: bool = True             # Online-first for production initial triage; pass --offline for local-only
    mode: str = "triage"            # "triage" (online TI + core checks) | "deep" (adds full local CLI/static investigation)
    scoring_mode: str = field(
        default_factory=lambda: str(load_scoring_overrides().get("scoring_mode") or SCORING_MODE)
    )
    use_llm: bool = False
    cache_path: Path = field(
        default_factory=lambda: Path(os.environ.get("TRIAGETOOL_CACHE", Path.home() / ".cache" / "triagetool" / "cache.db"))
    )
    cache_ttl_seconds: int = 86400  # 24 hours
    http_timeout: int = 5           # Snappy timeout so unreachable hosts don't stall triage
    max_depth: int = DEFAULT_MAX_DEPTH
    max_children: int = DEFAULT_MAX_CHILDREN
    max_member_bytes: int = DEFAULT_MAX_MEMBER_BYTES
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES
    yara_rules_dir: str | None = field(default_factory=lambda: os.environ.get("TRIAGETOOL_YARA_DIR"))
    allowlist_path: str | None = field(default_factory=lambda: os.environ.get("TRIAGETOOL_ALLOWLIST"))
    archive_password: str | None = None
    client_profile: Dict[str, Any] | None = None

    # Free / optional API keys (loaded once in __post_init__: env vars override ~/.config/triagetool/config.json)
    vt_api_key: Any = _UNSET
    abusech_auth_key: Any = _UNSET
    abuseipdb_api_key: Any = _UNSET
    otx_api_key: Any = _UNSET
    urlscan_api_key: Any = _UNSET
    hybrid_analysis_api_key: Any = _UNSET
    triage_api_key: Any = _UNSET
    misp_url: Any = _UNSET
    misp_api_key: Any = _UNSET
    webhook_url: Any = _UNSET

    # Free / local or cloud AI provider (auto | gemini | openai | anthropic | ollama)
    llm_provider: Any = _UNSET
    llm_base_url: Any = _UNSET
    llm_api_key: Any = _UNSET
    llm_model: Any = _UNSET

    # Optional Full QEMU/KVM VM sandbox base images (never modified; ephemeral CoW overlay used)
    qemu_windows_image: Any = _UNSET
    qemu_linux_image: Any = _UNSET
    qemu_memory_mb: Any = _UNSET
    qemu_timeout: Any = _UNSET
    wazuh_ignored_rules: Any = _UNSET

    def __post_init__(self) -> None:
        user_cfg = load_user_config()
        if self.vt_api_key is _UNSET:
            self.vt_api_key = os.environ.get("VT_API_KEY") or user_cfg.get("vt_api_key")
        if self.abusech_auth_key is _UNSET:
            self.abusech_auth_key = os.environ.get("ABUSECH_AUTH_KEY") or user_cfg.get("abusech_auth_key")
        if self.abuseipdb_api_key is _UNSET:
            self.abuseipdb_api_key = os.environ.get("ABUSEIPDB_API_KEY") or user_cfg.get("abuseipdb_api_key")
        if self.otx_api_key is _UNSET:
            self.otx_api_key = os.environ.get("OTX_API_KEY") or user_cfg.get("otx_api_key")
        if self.urlscan_api_key is _UNSET:
            self.urlscan_api_key = os.environ.get("URLSCAN_API_KEY") or user_cfg.get("urlscan_api_key")
        if self.hybrid_analysis_api_key is _UNSET:
            self.hybrid_analysis_api_key = os.environ.get("HYBRID_ANALYSIS_API_KEY") or user_cfg.get("hybrid_analysis_api_key")
        if self.triage_api_key is _UNSET:
            self.triage_api_key = os.environ.get("TRIAGE_API_KEY") or user_cfg.get("triage_api_key")
        if self.misp_url is _UNSET:
            self.misp_url = os.environ.get("MISP_URL") or user_cfg.get("misp_url")
        if self.misp_api_key is _UNSET:
            self.misp_api_key = os.environ.get("MISP_API_KEY") or user_cfg.get("misp_api_key")
        if self.webhook_url is _UNSET:
            self.webhook_url = os.environ.get("TRIAGETOOL_WEBHOOK_URL") or user_cfg.get("webhook_url")
        if self.llm_provider is _UNSET:
            self.llm_provider = os.environ.get("LLM_PROVIDER") or user_cfg.get("llm_provider") or "auto"
        if self.llm_base_url is _UNSET:
            self.llm_base_url = os.environ.get("LLM_BASE_URL") or user_cfg.get("llm_base_url") or "http://127.0.0.1:11434"
        if self.llm_api_key is _UNSET:
            self.llm_api_key = os.environ.get("LLM_API_KEY") or user_cfg.get("llm_api_key")
        if self.llm_model is _UNSET:
            self.llm_model = os.environ.get("LLM_MODEL") or user_cfg.get("llm_model") or "llama3.2"
        if self.qemu_windows_image is _UNSET:
            self.qemu_windows_image = os.environ.get("QEMU_WINDOWS_IMAGE") or user_cfg.get("qemu_windows_image")
        if self.qemu_linux_image is _UNSET:
            self.qemu_linux_image = os.environ.get("QEMU_LINUX_IMAGE") or user_cfg.get("qemu_linux_image")
        if self.qemu_memory_mb is _UNSET:
            raw_mem = os.environ.get("QEMU_MEMORY_MB") or user_cfg.get("qemu_memory_mb") or "2048"
            try:
                self.qemu_memory_mb = max(512, min(16384, int(raw_mem)))
            except ValueError:
                self.qemu_memory_mb = 2048
        if self.qemu_timeout is _UNSET:
            raw_to = os.environ.get("QEMU_TIMEOUT") or user_cfg.get("qemu_timeout") or "45"
            try:
                self.qemu_timeout = max(15, min(300, int(raw_to)))
            except ValueError:
                self.qemu_timeout = 45
        if self.wazuh_ignored_rules is _UNSET:
            self.wazuh_ignored_rules = os.environ.get("WAZUH_IGNORED_RULES") or user_cfg.get("wazuh_ignored_rules") or ""


def category_weight(artifact_type: str, category: str) -> float:
    return ARTIFACT_CATEGORY_WEIGHTS.get(artifact_type, ARTIFACT_CATEGORY_WEIGHTS["binary"]).get(category, 0.7)


def source_reliability(source: str) -> float:
    overrides = load_scoring_overrides().get("source_reliability") or {}
    if source in overrides:
        try:
            return max(0.30, min(0.99, float(overrides[source])))
        except (TypeError, ValueError):
            pass
    return DEFAULT_SOURCE_RELIABILITY.get(source, 0.70)
