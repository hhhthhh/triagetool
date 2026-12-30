# triagetool

An artifact-agnostic cybersecurity triage, sandbox detonation, and incident response workbench — built on **pure Python 3.12 standard library (zero external Python dependencies)** with a local Web GUI and CLI.

> Implements a two-axis **Risk (0.0–10.0) & Confidence (0%–100%)** scoring model with explicit guardrails and calibration — documented in [artifact_agnostic_triage_confidence_scoring_model.md](artifact_agnostic_triage_confidence_scoring_model.md).

---

## Why triagetool?

Most triage scripts call one API and print a score. `triagetool` covers the full local **SOC / MSSP analyst workflow** in a single portable tool that runs offline or online:

**Ingest → Triage & Score → Safely Detonate (with Simulated Internet) → Extract Forensics → Generate Hunt/Detection Kit → Manage Incident Case → Export Evidence Bundle**

---

## Key Features

### 1. Artifact-Agnostic Triage & Confidence Scoring
- Analyzes **emails (`.eml`)**, **archives (`.zip`, `.7z`, `.tar`, `.gz`)**, **documents (`.pdf`, Office)**, **scripts (`.ps1`, `.sh`, `.bat`, `.vbs`, `.js`, `.py`)**, **binaries (ELF, PE `.exe`/`.dll`)**, **PCAPs (`.pcap`, `.pcapng`)**, and raw indicators (**SHA-256/MD5, URLs, domains, IPs**).
- Separates **Risk Score** from **Confidence** (`coverage`, `agreement`, `mean reliability`) so *unknown ≠ benign*.
- Supports **Bayesian-linear** and **noisy-OR** scoring modes, deterministic guardrail precedence (malicious floor `≥ 9.0` vs. allowlist ceiling `≤ 1.0`), and **TP/FP feedback calibration**.
- Recursively inspects nested attachments/archives with cycle-safe, depth-bounded roll-up and zip-bomb / path-traversal guards.

### 2. Universal Cross-OS Sandbox with Zero-Egress FakeNet
- **Multi-Arch Docker Linux** (`Dockerfile.linux`): runs native and emulated ELFs (`x86_64`, `i386`, `arm`, `aarch64`, `mips`, `mipsel`, `sparc`, `sparc64`, `ppc`, `sh4`, `m68k`, `riscv64`) via `qemu-user-static` + `strace`.
- **Headless Docker Wine** (`Dockerfile.wine`): detonates Windows `.exe`, `.dll`, `.bat`, `.cmd`, `.vbs`, `.wsf`, and `.ps1` samples on Linux using a copy-on-symlink Wine prefix.
- **QEMU/KVM Full VM** (`QEMU_SETUP.md`): ephemeral Copy-on-Write `.qcow2` overlay support (base image never modified).
- **Email Bundle Detonation**: unpacks `.eml` attachments/nested archives, hashes and TIP-checks every artifact/URL, and detonates runnable payloads.
- **Simulated Internet Mode (FakeNet + PCAP — Default)** vs. **Air-Gapped (`--network=none`)**:
  - Built-in INetSim/FakeNet sidecar (`triagetool/sandboxes/sinkhole.py`) on an isolated `docker network create --internal` bridge (**zero internet or LAN egress**).
  - Transparent `iptables REDIRECT` + `SO_ORIGINAL_DST` captures hardcoded IPs and arbitrary ports.
  - Answers **DNS** (`A`, `AAAA`, `MX`, `TXT`, `CNAME`, `PTR`), **HTTP & decrypted TLS/HTTPS** (passes OS connectivity checks, serves harmless dummy payloads by extension, logs POST bodies), **SMTP**, **IRC**, **FTP**, and **raw TCP/UDP beacons**.
  - Captures Wireshark-ready `.pcap` files and parses them offline with a pure-stdlib PCAP/PCAPNG analyzer.
- **Optional Cloud Sandboxes**: Hybrid Analysis & Hatching Tria.ge integration.

### 3. Offline Forensics & Interactive Attack Graph
- **Multi-Layer Auto-Deobfuscator**: recursively unwraps up to 5 layers offline (PowerShell `-enc` UTF-16LE Base64, Gzip+Base64, JS `String.fromCharCode`, hex/URL escapes, Base64, and single-byte XOR) and re-scans decoded layers for IOCs and signatures.
- **Categorized Strings Explorer**: extracts ASCII and UTF-16LE wide strings grouped into URLs/IPs, Registry Keys, Shell/LOLBin Commands, File Paths, Crypto Wallets, and Anti-VM/Anti-Debug indicators.
- **Offline Variant Clustering**: 64-bucket MinHash byte-4gram fingerprint + PE `imphash` stored in SQLite to surface similar past samples.
- **Interactive SVG Attack-Chain Graph**: clickable nodes with inline MITRE ATT&CK TTP badges, upstream/downstream edge highlighting, and an execution context inspector (full URLs, `SO_ORIGINAL_DST`, decrypted POST bodies, static imports, and copy/pivot actions).

### 4. Respond & Hunt Workbench
One-click generation of analyst-ready outputs from every scan:
- Containment playbook checklist & plain-English client incident email
- **Microsoft Sentinel / Defender XDR (KQL)**, **Splunk (SPL)**, and **M365 / Exchange Purge** queries
- Auto-generated **YARA (`.yar`)**, **Sigma (`.sigma.yml`)**, and firewall/DNS/EDR blocklists
- Defanged text, **CSV**, and **STIX 2.1** IOC exports

### 5. MSSP / SOC Incident Response Case Workspace
- Full-width **Incident Cases** workspace backed by SQLite (WAL mode) with 4 tabs:
  - **Overview & Artifacts**: status, severity, lead analyst, initial access vector, linked scans, and live KPI strip (**Dwell Time**, **MTTC**, **Assets Contained**, **Playbook Progress**).
  - **Blast Radius**: affected hosts, users, mailboxes, and internal IPs with per-asset containment tracking and **1-click Auto-Detect from Linked Scans** (auto-flags client VIPs when paired with a Client Workspace).
  - **Timeline & Metrics**: auto-logged lifecycle/containment/task events plus manual milestone timestamps (`Patient Zero`, `Detected`, `Contained`, `Closed`).
  - **Playbook & PIR**: 4 selectable NIST-aligned templates (`Phishing / BEC`, `Malware / Endpoint`, `Ransomware / Active C2`, `Generic NIST 800-61`) — loading replaces prior tasks cleanly — plus Post-Incident Review (`Root Cause`, `Control Gaps`, `Lessons Learned`).
- **Combined Case Brief (HTML)** & **1-Click Evidence Bundle (`.zip`)**: packages reports, STIX 2.1 IOCs, YARA/Sigma rules, PCAPs, IR metrics, Blast Radius, Timeline, PIR, and a SHA-256 `MANIFEST.txt` for chain-of-custody handoff.
- **Client Workspaces**: owned domains (BEC detection), VIP names, allowlists, strict-offline policies, and cross-client campaign correlation.

---

## Architecture & Sandbox Safety Model

```mermaid
flowchart LR
    A["Artifact / Email / URL / PCAP"] --> B["Pipeline & Static Analyzers<br/>(Deobfuscator, Strings, MinHash, PCAP)"]
    B --> C["Two-Axis Scoring Engine<br/>(Risk 0–10 • Confidence 0–100% • Guardrails)"]
    C --> D["Respond & Hunt / Attack Graph /<br/>IR Case Workspace (SQLite WAL)"]

    subgraph Isolated["Zero-Egress Docker --internal Network"]
        M["Locked-Down Malware Container<br/>cap-drop=ALL • read-only • no-new-privileges • user=65534"]
        S["Trusted FakeNet + PCAP Sidecar<br/>iptables REDIRECT • DNS/HTTP/TLS/SMTP/IRC/FTP/TCP/UDP • tcpdump"]
        M -->|"No LAN / Internet Route"| S
    end

    A -.->|"Optional Detonation"| M
    S -.->|"fakenet.jsonl + capture.pcap"| C
```

---

## Quick Start

### 1. Launch the Local Web GUI
```bash
python3 -m triagetool serve
# Open http://127.0.0.1:8765 (pass --no-browser to skip auto-opening)
```

### 2. Run via CLI
```bash
# Initial triage (queries free TI sources when online)
python3 -m triagetool scan suspicious.eml
python3 -m triagetool scan "http://login-verify.example.invalid/account"

# Offline deep investigation (runs all available local CLI plugins)
python3 -m triagetool scan sample.bin --mode deep --offline

# Batch scan a directory
python3 -m triagetool scan-dir ./samples --offline

# Export JSON, Markdown, HTML, IOCs, or Respond & Hunt Kit
python3 -m triagetool scan sample.zip --format json --out report.json
python3 -m triagetool scan sample.zip --format md --out report.md
python3 -m triagetool scan suspicious.eml --response-kit
python3 -m triagetool scan suspicious.eml --export-iocs stix

# Enable AI semantic summary (Ollama local default, or Gemini/OpenAI/Anthropic)
python3 -m triagetool scan suspicious.eml --llm

# Inspect integrations, CLI plugins, or evaluate scoring calibration
python3 -m triagetool config
python3 -m triagetool plugins
python3 -m triagetool eval
```

### 3. Build Local Sandbox Images (One-Time Setup)
The GUI will prompt automatically when a sandbox image is missing, or build them manually via Docker:
```bash
docker build -t triagetool-sandbox-linux:latest -f triagetool/sandboxes/Dockerfile.linux triagetool/sandboxes/
docker build -t triagetool-sandbox-wine:latest  -f triagetool/sandboxes/Dockerfile.wine  triagetool/sandboxes/
docker build -t triagetool-sandbox-pcap:latest  -f triagetool/sandboxes/Dockerfile.pcap  triagetool/sandboxes/
```
See [triagetool/sandboxes/QEMU_SETUP.md](triagetool/sandboxes/QEMU_SETUP.md) for optional full-VM QEMU/KVM detonation.

### 4. Deploy with Docker Compose or Portainer
Run the full Web GUI, CLI inspection plugins (`file`, `readelf`, `pdfinfo`, `exiftool`, `7z`, `dig`, `whois`, `yara`), and local Docker/Wine/FakeNet sandboxes in a container:
```bash
# Build and start triagetool on http://localhost:8765
docker compose up -d --build

# Optional: pre-build all 3 local sandbox images (otherwise built on demand from the GUI)
docker compose --profile sandbox-build build

# Optional: include a local Ollama sidecar for 100% offline AI summaries
LLM_PROVIDER=ollama LLM_BASE_URL=http://ollama:11434 docker compose --profile ollama up -d --build
```

For **Portainer** deployments — including **Git Repository Stacks**, **Web Editor (prebuilt image)**, **Hardened (no Docker socket / non-root / read-only)**, and **Portainer App Templates (`deploy/portainer/templates.json`)** — see [deploy/portainer/README.md](deploy/portainer/README.md).

---

## Optional Free Integrations

Configure via **API Keys** in the left sidebar (saved locally to `~/.config/triagetool/config.json` with mode `0600`) or via environment variables:

| Variable | Service | Cost |
| :--- | :--- | :--- |
| *(none needed)* | **RDAP** domain age & **TLS** cert inspection | Free |
| `ABUSECH_AUTH_KEY` | **MalwareBazaar**, **URLhaus**, & **ThreatFox** (abuse.ch) | Free |
| `VT_API_KEY` | **VirusTotal** v3 (incl. passive behaviour summary) | Free tier |
| `ABUSEIPDB_API_KEY` | **AbuseIPDB** v2 | Free tier |
| `OTX_API_KEY` | **AlienVault OTX** | Free tier |
| `URLSCAN_API_KEY` | **urlscan.io** (passive exact-URL / domain lookup) | Free tier |
| `HYBRID_ANALYSIS_API_KEY` | **Hybrid Analysis** cloud sandbox | Free tier |
| `TRIAGE_API_KEY` | **Hatching Tria.ge** cloud sandbox | Free tier |
| `MISP_URL` / `MISP_API_KEY` | **MISP** event push | Self-hosted |
| `TRIAGETOOL_YARA_DIR` | External `.yar`/`.yara` rules (`yara-python` or `yara` CLI) | Free |
| `LLM_PROVIDER` / `LLM_API_KEY` / `LLM_MODEL` | **Ollama** (local offline), **Gemini**, **OpenAI-compatible**, or **Anthropic** | Free / BYO |

---

## Testing

```bash
python3 -m unittest discover -s tests -v
```
Current suite: **72 unit & integration tests** covering scoring guardrails, pipeline recursion, email/archive/script/binary/PCAP analyzers, FakeNet responders, offline forensics & MinHash clustering, Evidence Bundles, IR Case lifecycle, CSRF checks, and CLI/HTTP endpoints.

---

## Project Layout

```text
triagetool/
├── analyzers/          # email, archive, document, script, binary, pcap, forensics, threat_intel, llm_semantic
├── scoring/            # two-axis risk/confidence engine & guardrail precedence
├── sandboxes/          # Dockerfile.linux, Dockerfile.wine, Dockerfile.pcap, sinkhole.py (FakeNet), start_fakenet.sh
├── gui/                # stdlib ThreadingHTTPServer API + static vanilla HTML/CSS/JS SPA
├── plugins/            # optional local CLI wrappers (file, readelf, pdfinfo, 7z, clamscan, dig, etc.)
├── models/             # Signal & ArtifactBundle dataclasses
├── sandbox.py          # local/cloud detonation orchestration & FakeNet log parser
├── storage.py          # SQLite WAL store (history, IOC index, fingerprints, clients, IR cases)
├── response_kit.py     # KQL, SPL, M365 purge, YARA, Sigma, playbook & client email generator
├── evidence.py         # chain-of-custody ZIP + SHA-256 MANIFEST.txt exporter
├── reporters.py        # terminal, JSON, Markdown, HTML, and Case Brief renderers
├── eval.py             # TP/FP feedback scoring calibration
└── cli.py              # CLI entry points
tests/                  # 72 unittest modules (zero external deps)
```

---

## Security & Scope Notes
- Designed for **authorized local triage and incident response** (single-user localhost workbench, CSRF origin checks enabled on the HTTP server; not intended to be exposed directly to the public internet).
- **Simulated Internet** mode uses an isolated Docker `--internal` bridge with no external routing. Only use real malware samples inside environments you own and authorize.
