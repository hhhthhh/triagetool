"""Built-in curated signature engine + optional external YARA CLI / yara-python support."""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Pattern

from ..config import category_weight, source_reliability
from ..models.signals import ArtifactBundle, Signal


@dataclass(frozen=True)
class SignatureRule:
    rule_id: str
    title: str
    description: str
    pattern: Pattern[bytes]
    severity: float
    category: str = "static_analysis"
    direction: str = "malicious"
    verified_malware: bool = False  # If True, triggers source="yara_rule" high-fidelity guardrail


BUILTIN_RULES: List[SignatureRule] = [
    SignatureRule(
        rule_id="sig_eicar",
        title="EICAR Test Malware Signature",
        description="Matched standard EICAR antivirus test string.",
        pattern=re.compile(rb"X5O!P%@AP\[4\\PZX54\(P\^\)7CC\)7\}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H\+H\*"),
        severity=0.95,
        category="reputation",
        verified_malware=True,
    ),
    SignatureRule(
        rule_id="sig_ps_download_cradle",
        title="PowerShell Download & Execute Cradle",
        description="Detected PowerShell IEX / DownloadString / WebClient cradle pattern.",
        pattern=re.compile(rb"(?i)(?:iex|invoke-expression)\s*\(.*(?:downloadstring|downloaddata|webclient|invoke-restmethod|irm\s|curl\s)"),
        severity=0.88,
        category="behavioral",
    ),
    SignatureRule(
        rule_id="sig_ps_encoded",
        title="Obfuscated PowerShell Encoded Command",
        description="Detected PowerShell -EncodedCommand / hidden window execution flags.",
        pattern=re.compile(rb"(?i)powershell(?:\.exe)?\b.{0,80}(?:-enc|-encodedcommand|-w\s+hidden|-windowstyle\s+hidden)"),
        severity=0.82,
        category="static_analysis",
    ),
    SignatureRule(
        rule_id="sig_js_dropper",
        title="JavaScript ActiveX / WScript Dropper Pattern",
        description="Detected WScript.Shell / ActiveXObject / MSXML2.XMLHTTP dropper primitives.",
        pattern=re.compile(rb"(?i)(?:wscript\.shell|activexobject\s*\(\s*['\"](?:wscript|msxml2|adodb\.stream)|scripting\.filesystemobject)"),
        severity=0.86,
        category="behavioral",
    ),
    SignatureRule(
        rule_id="sig_vbs_dropper",
        title="VBScript Execution / Download Primitive",
        description="Detected CreateObject with Shell/XMLHTTP/ADODB.Stream.",
        pattern=re.compile(rb"(?i)createobject\s*\(\s*['\"](?:wscript\.shell|msxml2\.xmlhttp|adodb\.stream|shell\.application)['\"]\s*\)"),
        severity=0.84,
        category="behavioral",
    ),
    SignatureRule(
        rule_id="sig_bash_reverse_shell",
        title="Shell Reverse Shell / Pipe-to-Shell Pattern",
        description="Detected common reverse shell or remote curl|sh execution pattern.",
        pattern=re.compile(rb"(?i)(?:/dev/tcp/\d+\.\d+\.\d+\.\d+/\d+|(?:curl|wget)\s+[^\n|]{5,120}\|\s*(?:sh|bash)\b|nc\s+-[a-z]*e\s+/bin/(?:ba)?sh)"),
        severity=0.90,
        category="behavioral",
    ),
    SignatureRule(
        rule_id="sig_office_macro",
        title="Office Macro Auto-Execution Indicator",
        description="Detected AutoOpen / Document_Open / Workbook_Open macro trigger alongside Shell execution.",
        pattern=re.compile(rb"(?i)(?:autoopen|auto_open|document_open|workbook_open).{0,250}(?:shell|wscript|powershell|urldownloadtofile)"),
        severity=0.85,
        category="behavioral",
    ),
    SignatureRule(
        rule_id="sig_pdf_js_action",
        title="PDF Active JavaScript / Launch Action",
        description="PDF contains /JavaScript, /JS, /OpenAction, or /Launch objects.",
        pattern=re.compile(rb"/(?:JavaScript|JS|Launch)\b"),
        severity=0.75,
        category="static_analysis",
    ),
    SignatureRule(
        rule_id="sig_eval_obfuscation",
        title="Dynamic Code Evaluation with Encoding",
        description="Detected eval/exec combined with base64/fromCharCode/unescape decoding.",
        pattern=re.compile(rb"(?i)(?:eval|exec)\s*\(.{0,100}(?:atob|base64|fromcharcode|unescape|chr\()"),
        severity=0.78,
        category="static_analysis",
    ),
    SignatureRule(
        rule_id="sig_credential_prompt",
        title="Suspicious Credential Harvesting Keywords",
        description="Detected form/script referencing password capture with suspicious action.",
        pattern=re.compile(rb"(?i)(?:verify your account|account (?:has been )?suspended|confirm your password|urgent wire transfer|immediately update your billing)"),
        severity=0.58,
        category="anomaly",
    ),
    SignatureRule(
        rule_id="sig_lolbin_abuse",
        title="LOLBin / Living-off-the-Land Execution",
        description="Detected certutil, mshta, rundll32, regsvr32, or bitsadmin download/exec pattern.",
        pattern=re.compile(rb"(?i)\b(?:certutil\s+-urlcache|mshta\s+http|bitsadmin\s+/transfer|regsvr32\s+/s\s+/n\s+/u|rundll32\s+javascript:)"),
        severity=0.86,
        category="behavioral",
    ),
]


def _run_external_yara(data: bytes, rules_dir: Optional[str]) -> Optional[List[str]]:
    """Run optional external yara CLI or yara-python if installed and rules_dir is configured."""
    if not rules_dir:
        return None
    rdir = Path(rules_dir)
    if not rdir.is_dir():
        return None
    rule_files = sorted(str(p) for p in rdir.rglob("*.yar*"))
    if not rule_files:
        return None

    # Prefer yara-python if installed
    try:
        import yara  # type: ignore

        matches: List[str] = []
        for rf in rule_files:
            rules = yara.compile(filepath=rf)
            for m in rules.match(data=data):
                matches.append(m.rule)
        return matches
    except ImportError:
        pass

    # Fallback to yara CLI binary
    yara_bin = shutil.which("yara")
    if not yara_bin:
        return None
    matches = []
    with tempfile.NamedTemporaryFile(delete=True) as tmp:
        tmp.write(data)
        tmp.flush()
        for rf in rule_files:
            proc = subprocess.run(
                [yara_bin, "-w", rf, tmp.name],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            for line in proc.stdout.splitlines():
                parts = line.strip().split()
                if parts:
                    matches.append(parts[0])
    return matches


def run_signatures(bundle: ArtifactBundle, data: bytes, yara_rules_dir: Optional[str] = None) -> None:
    """Scan bytes with built-in curated rules and optional external YARA rules."""
    if not data:
        bundle.mark_no_data("signatures")
        return

    hits = 0
    for rule in BUILTIN_RULES:
        if rule.pattern.search(data):
            hits += 1
            src = "yara_rule" if rule.verified_malware else "builtin_signature"
            bundle.add_signal(
                Signal(
                    signal_id=f"{bundle.artifact_id[:12]}:{rule.rule_id}",
                    category=rule.category,
                    source=src,
                    title=rule.title,
                    description=rule.description,
                    severity=rule.severity,
                    weight=category_weight(bundle.artifact_type, rule.category),
                    reliability=source_reliability(src),
                    direction=rule.direction,
                    evidence_ref=f"rule:{rule.rule_id}",
                    metadata={"rule_id": rule.rule_id, "verified_malware": rule.verified_malware},
                )
            )

    ext_matches = _run_external_yara(data, yara_rules_dir)
    if ext_matches:
        for rule_name in ext_matches:
            hits += 1
            bundle.add_signal(
                Signal(
                    signal_id=f"{bundle.artifact_id[:12]}:yara:{rule_name}",
                    category="static_analysis",
                    source="yara_rule",
                    title=f"YARA Rule Match: {rule_name}",
                    description=f"External YARA rule '{rule_name}' matched this artifact.",
                    severity=0.90,
                    weight=category_weight(bundle.artifact_type, "static_analysis"),
                    reliability=source_reliability("yara_rule"),
                    direction="malicious",
                    evidence_ref=f"yara:{rule_name}",
                )
            )

    if hits == 0:
        bundle.add_signal(
            Signal(
                signal_id=f"{bundle.artifact_id[:12]}:signatures_clean",
                category="static_analysis",
                source="builtin_signature",
                title="No Malware/Dropper Signatures Matched",
                description=f"Scanned against {len(BUILTIN_RULES)} built-in rules with zero hits.",
                severity=0.52,
                weight=category_weight(bundle.artifact_type, "static_analysis") * 0.75,
                reliability=0.78,
                direction="benign",
                evidence_ref="signatures:clean",
                metadata={"baseline_clean": True},
            )
        )

    bundle.mark_succeeded("signatures")
    bundle.metadata["signature_hits"] = hits
