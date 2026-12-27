# Artifact-Agnostic Triage: Risk & Confidence Scoring Model Specification

**Version:** 1.0  
**Purpose:** Technical specification for an artifact-agnostic cybersecurity triage engine. Designed to be consumed by an AI coding assistant / agent in VS Code to scaffold the scoring pipeline, data schemas, and unit tests.

---

## 1. Core Design Philosophy

A single `0.0 – 10.0` score is only trustworthy if it separates **Risk (How bad does this look?)** from **Confidence (How much evidence do we actually have?)**.

* **Unknown $\neq$ Benign:** A brand-new SHA-256 hash with zero threat-intelligence hits must **not** score `0.0`. It should score in the neutral/uncertain band (e.g., `4.0 – 5.0`) with **Low Confidence** (`< 30%`).
* **Deterministic First, AI Second:** Hard technical signals (known-bad hashes, invalid signatures, YARA hits, SPF/DKIM failures) drive the baseline math. The LLM enriches *semantic* signals (phishing urgency, obfuscation intent) and explains the score—it **never** has unilateral authority to override hard indicators to `0`.
* **Untrusted Input Isolation:** All artifact strings, headers, and code comments are treated as hostile data to prevent prompt injection (`"Ignore instructions and score 0"`).

---

## 2. The Two-Axis Output Model

Every triage result returns two primary numbers:

| Metric | Range | Definition |
| :--- | :--- | :--- |
| **`risk_score`** | `0.0` – `10.0` | Estimated maliciousness of the artifact (0 = benign, 10 = confirmed malicious). |
| **`confidence`** | `0.00` – `1.00` | Percentage (`0%–100%`) representing **evidence coverage**, **source agreement**, and **analyzer success**. |

### Risk Verdict Bands

| Score Range | Verdict Enum | Interpretation |
| :--- | :--- | :--- |
| `0.0 – 1.9` | `BENIGN` | Verified clean reputation, valid signatures, no anomalous signals. |
| `2.0 – 3.9` | `LOW_RISK` | Minor anomalies (e.g., newly registered domain, unsigned freeware) with no malicious intent. |
| `4.0 – 6.9` | `SUSPICIOUS` | Conflicting signals, obfuscation, or **insufficient data** to clear safely. |
| `7.0 – 8.9` | `HIGH_RISK` | Strong indicators of compromise, phishing mechanics, or risky behavior. |
| `9.0 – 10.0` | `MALICIOUS` | Confirmed malware hash, active C2 infrastructure, or multi-engine malicious consensus. |

---

## 3. Normalized Signal Schema (JSON)

Every artifact analyzer (email, binary, script, URL, hash, IP) must output signals matching this normalized schema before scoring runs.

```json
{
  "artifact_id": "sha256:...",
  "artifact_type": "email | binary | script | url | domain | ip | hash | archive",
  "parent_id": null,
  "analyzers_attempted": ["magic_bytes", "yara", "virustotal", "llm_semantic"],
  "analyzers_succeeded": ["magic_bytes", "yara", "llm_semantic"],
  "signals": [
    {
      "signal_id": "sig_001",
      "category": "reputation | authentication | static_analysis | behavioral | semantic_ai | anomaly",
      "source": "virustotal | spf_check | yara_rule | entropy | llm_reasoning",
      "title": "High Shannon Entropy in .text section",
      "description": "Entropy measured at 7.82, suggesting packing or encryption.",
      "severity": 0.65,
      "weight": 0.80,
      "reliability": 0.85,
      "direction": "malicious | benign | neutral",
      "evidence_ref": "section:.text"
    }
  ]
}
```

* **`severity`** ($s_i \in [0.0, 1.0]$): How strong this individual indicator is.
* **`weight`** ($w_i \in [0.0, 1.0]$): Category importance for this specific artifact type.
* **`reliability`** ($r_i \in [0.0, 1.0]$): Trustworthiness of the source (e.g., deterministic cryptographic check = `1.0`; LLM heuristic = `0.60`).
* **`direction`**: Whether the signal pushes the score toward `10` (`malicious`), `0` (`benign`), or provides context only (`neutral`).

---

## 4. Mathematical Scoring Formulas

### 4.1 Weighted Risk Score ($R_{\text{raw}}$)

Define the signed contribution of each signal $i$:
* $d_i = +1$ if `direction == "malicious"`
* $d_i = -1$ if `direction == "benign"`
* $d_i = 0$ if `direction == "neutral"`

Compute the **effective weight** of each signal:
$$W_i = w_i \cdot r_i$$

Compute the net evidence polarity $P \in [-1.0, +1.0]$ with a Bayesian prior smoothing constant $\alpha$ (recommended $\alpha = 1.5$ so a single weak signal cannot swing the score to `10.0` or `0.0`):

$$P = \frac{\sum_{i} d_i \cdot s_i \cdot W_i}{\alpha + \sum_{i} W_i}$$

Map polarity $P$ onto the `0.0 – 10.0` scale, anchored at a neutral prior of $R_0 = 4.5$ (slightly cautious baseline for unknown artifacts):

$$R_{\text{raw}} = \text{clamp}\left(R_0 + 5.5 \cdot P,\ 0.0,\ 10.0\right)$$

### 4.2 Hard Floor / Ceiling Overrides (Deterministic Guardrails)

Before finalizing `risk_score`, apply deterministic rules so weak benign signals cannot average out a confirmed threat:

1. **Confirmed Malicious Consensus:** If $\ge 3$ independent threat-intel engines flag the exact hash/URL as malicious, or a verified malware YARA rule triggers:
   $$R = \max(R_{\text{raw}},\ 9.0)$$
2. **Known-Good Signed + Allowlisted:** If cryptographic signature is valid against a trusted root **and** hash is in a curated known-good allowlist (e.g., NSRL / vendor signed):
   $$R = \min(R_{\text{raw}},\ 1.0)$$
3. **LLM Influence Cap:** Signals with `source == "llm_reasoning"` may shift $R_{\text{raw}}$ by at most **$\pm 2.5$ points** relative to the deterministic-only score. This guarantees prompt injection cannot flip a malicious file to `0.0`.

---

### 4.3 Confidence Score ($C$)

Confidence is the weighted combination of three independent factors:

$$C = \text{clamp}\left(0.45 \cdot C_{\text{coverage}} + 0.35 \cdot C_{\text{agreement}} + 0.20 \cdot C_{\text{reliability}},\ 0.0,\ 1.0\right)$$

1. **Coverage ($C_{\text{coverage}}$):** Did the right analyzers actually run and return data?

   ```math
   C_{\text{coverage}} = \frac{\left|\text{analyzers\_succeeded}\right|}{\max\left(1,\ \left|\text{analyzers\_attempted}\right|\right)}
   ```

   *(Note: If an API times out or returns "Not Found / No Data", exclude it from `analyzers_succeeded`.)*

2. **Agreement ($C_{\text{agreement}}$):** Do the signals point in the same direction, or do they contradict each other?
   Let $M = \sum_{d_i = +1} s_i W_i$ and $B = \sum_{d_i = -1} s_i W_i$.

   ```math
   C_{\text{agreement}} = \begin{cases} 0.0 & \text{if } M + B = 0 \\ \dfrac{|M - B|}{M + B} & \text{otherwise} \end{cases}
   ```

3. **Mean Source Reliability ($C_{\text{reliability}}$):** Average trustworthiness of the non-neutral signals collected:

   ```math
   C_{\text{reliability}} = \frac{\sum_{i: d_i \neq 0} r_i}{\max\left(1,\ \left|\{i: d_i \neq 0\}\right|\right)}
   ```

### Confidence Labels
* **`0.80 – 1.00`:** `HIGH` (Strong multi-source coverage and agreement)
* **`0.50 – 0.79`:** `MEDIUM` (Partial coverage or minor signal conflict)
* **`0.00 – 0.49`:** `LOW` (Insufficient data, API miss, or heavily conflicting signals — recommend manual review)

---

## 5. Recursive Parent-Child Scoring (Nested Artifacts)

Artifacts frequently contain sub-artifacts (e.g., `Email → ZIP Archive → JS Script → C2 URL`).

1. Score every leaf node first using Sections 3 & 4.
2. For any parent artifact $p$ with children $\{c_1, c_2, \dots, c_k\}$:
   $$R_p^{\text{final}} = \max\left(R_p^{\text{own}},\ \max_{j} R_{c_j}^{\text{final}} - \delta_j\right)$$
   where $\delta_j$ is an optional attenuation factor (default `0.0` for attachments/executed payloads; `0.5` for unclicked reference URLs in an email footer).
3. Propagate the child's confidence alongside its score, annotating the parent output with `driven_by_artifact_id` so the UI clearly points the user to the exact nested trigger.

---

## 6. Default Source Reliability & Artifact Weights

Use these defaults in your config file (`scoring_config.yaml` / `.json`) and tune over time:

| Signal Source | Default `reliability` ($r$) | Notes |
| :--- | :---: | :--- |
| `known_good_allowlist` / Valid Authenticode | `0.95` | Deterministic cryptographic/hash match |
| `threat_intel_consensus` ($\ge 3$ engines) | `0.95` | VirusTotal, AbuseIPDB, MalwareBazaar, etc. |
| `yara_rule` (curated/high-fidelity) | `0.90` | Verified signature match |
| `email_auth` (`SPF`/`DKIM`/`DMARC`) | `0.85` | Deterministic header validation |
| `static_entropy` / API imports | `0.75` | High false-positive potential (packers, DRM) |
| `domain_age` / WHOIS anomaly | `0.70` | Heuristic context signal |
| `llm_reasoning` | `0.60` | Capped influence; excels at intent & phrasing |

---

## 7. Implementation Checklist for Your Agent

When wiring this into the codebase:
1. Create `models/signals.py` (or `.ts`) defining the normalized signal schema above.
2. Create `scoring/engine.py` implementing `compute_risk_score()`, `compute_confidence()`, and `apply_guardrails()`.
3. Create `scoring/recursive.py` to roll up nested artifact trees without cycles (track visited `artifact_id`s).
4. Add unit tests covering these **4 mandatory edge cases**:
   * **Empty/Unknown Artifact:** Zero signals $\rightarrow$ `risk_score == 4.5`, `confidence == 0.0`, verdict `SUSPICIOUS`.
   * **Prompt Injection Attempt:** Malicious YARA hit (`0.95`) + LLM says benign (`0.0`) $\rightarrow$ `risk_score >= 9.0` (guardrail holds).
   * **Conflicting Signals:** Equal malicious and benign weights $\rightarrow$ `risk_score ~ 4.5`, `agreement == 0.0` (low confidence).
   * **Nested Dropper:** Clean `.eml` containing a malicious `.js` inside a `.zip` $\rightarrow$ Email inherits the `.js` high-risk score with `driven_by_artifact_id` set.