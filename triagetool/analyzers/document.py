"""Deep structural analyzer for PDF, OOXML (docx/xlsx/pptx/docm/xlsm), and RTF documents."""

from __future__ import annotations

import io
import re
import zipfile
from typing import List

from ..config import category_weight, source_reliability
from ..models.signals import ArtifactBundle, Signal

PDF_DANGER_TOKENS = [
    (rb"/JavaScript\b|/JS\b", "PDF Embedded JavaScript Object", 0.82, "behavioral"),
    (rb"/OpenAction\b", "PDF Auto-Execute /OpenAction", 0.72, "behavioral"),
    (rb"/AA\b", "PDF Additional Actions (/AA)", 0.65, "behavioral"),
    (rb"/Launch\b", "PDF External /Launch Action", 0.88, "behavioral"),
    (rb"/EmbeddedFile\b", "PDF Embedded File Stream", 0.60, "static_analysis"),
    (rb"/RichMedia\b", "PDF RichMedia / Flash Object", 0.65, "static_analysis"),
]
PDF_URI_RE = re.compile(rb"/URI\s*\(([^)]{4,300})\)")
EXT_REL_RE = re.compile(rb'TargetMode\s*=\s*"External".{0,200}Target\s*=\s*"([^"]+)"', re.IGNORECASE | re.DOTALL)


def analyze_document(bundle: ArtifactBundle, data: bytes, fmt: str) -> str:
    """Deeply inspect PDF / OOXML / RTF bytes. Returns extracted text for downstream scanning."""
    if not data:
        bundle.mark_no_data("document_analysis")
        return ""

    if data.startswith(b"%PDF-"):
        return _analyze_pdf(bundle, data)
    if data.startswith(b"PK\x03\x04") and fmt == "ooxml":
        return _analyze_ooxml(bundle, data)
    if data.startswith(b"{\\rtf"):
        return _analyze_rtf(bundle, data)

    bundle.mark_no_data("document_analysis")
    return ""


def _analyze_pdf(bundle: ArtifactBundle, data: bytes) -> str:
    hits = 0
    for pat, title, sev, cat in PDF_DANGER_TOKENS:
        if re.search(pat, data):
            hits += 1
            bundle.add_signal(
                Signal(
                    signal_id=f"{bundle.artifact_id[:12]}:pdf_{hits}",
                    category=cat,
                    source="document_analysis",
                    title=title,
                    description="Detected active/embedded object in PDF structure.",
                    severity=sev,
                    weight=category_weight("document", cat),
                    reliability=0.84,
                    direction="malicious",
                    evidence_ref="pdf:object",
                )
            )

    uris = [m.group(1).decode("latin-1", errors="ignore") for m in PDF_URI_RE.findall(data)]
    if uris:
        bundle.metadata["pdf_uris"] = uris[:15]

    if hits == 0:
        bundle.add_signal(
            Signal(
                signal_id=f"{bundle.artifact_id[:12]}:pdf_struct_clean",
                category="static_analysis",
                source="document_analysis",
                title="Clean PDF Structure (No JS/Launch/Auto-Action)",
                description="No /JavaScript, /Launch, /OpenAction, /AA, or /EmbeddedFile tokens detected.",
                severity=0.55,
                weight=0.70,
                reliability=0.82,
                direction="benign",
                evidence_ref="pdf:structure",
                metadata={"baseline_clean": True},
            )
        )
    bundle.mark_succeeded("document_analysis")
    return "\n".join(uris)


def _analyze_ooxml(bundle: ArtifactBundle, data: bytes) -> str:
    hits = 0
    texts: List[str] = []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = zf.namelist()
            bundle.metadata["ooxml_entries"] = len(names)

            # Macro storage check
            macros = [n for n in names if "vbaproject.bin" in n.lower() or "vbadata.xml" in n.lower()]
            if macros:
                hits += 1
                bundle.add_signal(
                    Signal(
                        signal_id=f"{bundle.artifact_id[:12]}:ooxml_macro",
                        category="behavioral",
                        source="document_analysis",
                        title="Office Document Contains VBA Macros",
                        description=f"Found macro storage inside OOXML package: {', '.join(macros)}.",
                        severity=0.82,
                        weight=category_weight("document", "behavioral"),
                        reliability=0.90,
                        direction="malicious",
                        evidence_ref=macros[0],
                    )
                )

            # Embedded executables / ActiveX / OLE
            embedded = [n for n in names if "embeddings/" in n.lower() or "activex/" in n.lower()]
            if embedded:
                hits += 1
                bundle.add_signal(
                    Signal(
                        signal_id=f"{bundle.artifact_id[:12]}:ooxml_embedded",
                        category="static_analysis",
                        source="document_analysis",
                        title=f"Embedded OLE/ActiveX Object(s) ({len(embedded)})",
                        description=f"Found embedded objects: {', '.join(embedded[:4])}.",
                        severity=0.72,
                        weight=category_weight("document", "static_analysis"),
                        reliability=0.85,
                        direction="malicious",
                        evidence_ref=embedded[0],
                    )
                )

            # External relationship (template injection / remote payload)
            for n in names:
                if n.endswith(".rels"):
                    with zf.open(n) as rf:
                        raw = rf.read(200_000)
                    for m in EXT_REL_RE.findall(raw):
                        target = m.decode("utf-8", errors="ignore")
                        if target.lower().startswith(("http://", "https://", "file://", "\\\\")):
                            hits += 1
                            bundle.add_signal(
                                Signal(
                                    signal_id=f"{bundle.artifact_id[:12]}:ooxml_ext_rel_{hits}",
                                    category="behavioral",
                                    source="document_analysis",
                                    title="External Relationship / Remote Template Reference",
                                    description=f"OOXML {n} loads external target: {target[:120]}",
                                    severity=0.76,
                                    weight=category_weight("document", "behavioral"),
                                    reliability=0.86,
                                    direction="malicious",
                                    evidence_ref=n,
                                )
                            )
                            texts.append(target)
                elif n.endswith(".xml") and ("document.xml" in n or "sharedstrings.xml" in n):
                    with zf.open(n) as xf:
                        raw = xf.read(500_000)
                    stripped = re.sub(rb"<[^>]+>", b" ", raw).decode("utf-8", errors="ignore")
                    texts.append(stripped)
    except zipfile.BadZipFile as exc:
        bundle.mark_failed("document_analysis", str(exc))
        return ""

    if hits == 0:
        bundle.add_signal(
            Signal(
                signal_id=f"{bundle.artifact_id[:12]}:ooxml_clean",
                category="static_analysis",
                source="document_analysis",
                title="Clean OOXML Document (No Macros/ActiveX/External Refs)",
                description="Inspected Office package entries; no macros, OLE embeddings, or remote templates found.",
                severity=0.55,
                weight=0.70,
                reliability=0.84,
                direction="benign",
                evidence_ref="ooxml:structure",
                metadata={"baseline_clean": True},
            )
        )
    bundle.mark_succeeded("document_analysis")
    return "\n".join(texts)


def _analyze_rtf(bundle: ArtifactBundle, data: bytes) -> str:
    hits = 0
    if re.search(rb"\\objdata\b|\\objemb\b|\\object\b", data, re.IGNORECASE):
        hits += 1
        bundle.add_signal(
            Signal(
                signal_id=f"{bundle.artifact_id[:12]}:rtf_embedded_obj",
                category="behavioral",
                source="document_analysis",
                title="RTF Contains Embedded Object (\\objdata/\\object)",
                description="Common vector for Office equation editor and OLE exploits.",
                severity=0.78,
                weight=category_weight("document", "behavioral"),
                reliability=0.84,
                direction="malicious",
                evidence_ref="rtf:objdata",
            )
        )
    if hits == 0:
        bundle.add_signal(
            Signal(
                signal_id=f"{bundle.artifact_id[:12]}:rtf_clean",
                category="static_analysis",
                source="document_analysis",
                title="Clean RTF Structure (No Embedded Objects)",
                description="No \\objdata or \\object exploit vectors detected.",
                severity=0.45,
                weight=0.60,
                reliability=0.78,
                direction="benign",
                evidence_ref="rtf:structure",
                metadata={"baseline_clean": True},
            )
        )
    bundle.mark_succeeded("document_analysis")
    return data.decode("latin-1", errors="ignore")[:50_000]
