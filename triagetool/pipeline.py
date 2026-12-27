"""End-to-end triage pipeline: ingestion -> child extraction -> analyzers -> scoring."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Optional, Set

from .analyzers.archive import extract_archive
from .analyzers.binary import analyze_elf, analyze_entropy, analyze_pe
from .analyzers.document import analyze_document
from .analyzers.email_analyzer import analyze_email
from .analyzers.forensics import run_offline_forensics
from .analyzers.llm_semantic import analyze_with_llm
from .analyzers.network import inspect_tls
from .analyzers.pcap_analyzer import analyze_pcap
from .analyzers.script import analyze_script_content, analyze_url_or_domain
from .analyzers.signatures import run_signatures
from .analyzers.threat_intel import LookupCache, run_threat_intel
from .plugins import PluginContext, PluginManager
from .analyzers.utils import (
    classify_indicator,
    compute_hashes,
    detect_magic,
    extension_mismatch,
    extract_iocs,
    extract_strings,
    has_double_extension,
    load_allowlist,
)
from .config import RuntimeConfig, category_weight, source_reliability
from .models.signals import ArtifactBundle, Signal, TriageResult
from .scoring.recursive import score_tree


def triage_file(path: str | Path, cfg: Optional[RuntimeConfig] = None) -> TriageResult:
    cfg = cfg or RuntimeConfig()
    p = Path(path)
    data = p.read_bytes()
    return triage_bytes(data, filename=p.name, cfg=cfg)


_PLUGIN_MANAGER_CACHE: Optional[PluginManager] = None


def _get_plugin_manager() -> PluginManager:
    global _PLUGIN_MANAGER_CACHE
    if _PLUGIN_MANAGER_CACHE is None:
        _PLUGIN_MANAGER_CACHE = PluginManager()
    return _PLUGIN_MANAGER_CACHE


def _apply_client_context(cfg: RuntimeConfig, allowlist: Set[str]) -> tuple[RuntimeConfig, Set[str]]:
    profile = cfg.client_profile
    if not isinstance(profile, dict):
        return cfg, allowlist
    merged = set(allowlist)
    for item in profile.get("allowlist") or []:
        if item:
            merged.add(str(item).strip().lower())
    if profile.get("strict_offline"):
        from dataclasses import replace
        from .analyzers.llm_semantic import _detect_provider

        disable_llm = cfg.use_llm and _detect_provider(cfg) != "ollama"
        cfg = replace(cfg, online=False, use_llm=False if disable_llm else cfg.use_llm)
    return cfg, merged


def _prepare_runtime(cfg: Optional[RuntimeConfig]) -> tuple[RuntimeConfig, Optional[LookupCache], Set[str], PluginManager]:
    cfg = cfg or RuntimeConfig()
    allowlist = load_allowlist(cfg.allowlist_path)
    cfg, allowlist = _apply_client_context(cfg, allowlist)
    cache = LookupCache(cfg.cache_path, cfg.cache_ttl_seconds) if cfg.online else None
    return cfg, cache, allowlist, _get_plugin_manager()


def _finalize_client_metadata(bundle: ArtifactBundle, cfg: RuntimeConfig) -> None:
    if isinstance(cfg.client_profile, dict):
        cname = cfg.client_profile.get("name", "")
        bundle.metadata["client_name"] = cname
        if cfg.client_profile.get("strict_offline"):
            bundle.metadata["offline_warning"] = f"Strict offline policy enforced for client '{cname}' (external TI and cloud AI disabled)."


def _check_client_vip_bec(bundle: ArtifactBundle, cfg: RuntimeConfig) -> None:
    profile = cfg.client_profile
    if not isinstance(profile, dict):
        return
    vips = [str(v).strip() for v in (profile.get("vip_names") or []) if str(v).strip()]
    owned_domains = {str(d).strip().lower() for d in (profile.get("domains") or []) if str(d).strip()}
    if not vips:
        return
    from_hdr = str(bundle.metadata.get("from") or "")
    if not from_hdr:
        return
    from email.utils import parseaddr

    disp, addr = parseaddr(from_hdr)
    sender_dom = addr.split("@", 1)[1].lower().strip() if "@" in addr else ""
    if sender_dom and sender_dom in owned_domains:
        return
    disp_l = (disp or "").lower()
    for vip in vips:
        if vip.lower() in disp_l:
            bundle.add_signal(
                Signal(
                    signal_id=f"{bundle.artifact_id[:12]}:client_vip_bec",
                    category="authentication",
                    source="client_vip_check",
                    title=f"Client VIP Impersonation ({vip})",
                    description=f"Display name matches VIP '{vip}' for client '{profile.get('name', '')}', but sender domain '{sender_dom or 'unknown'}' is outside owned domains.",
                    severity=0.88,
                    weight=0.95,
                    reliability=0.90,
                    direction="malicious",
                    evidence_ref=f"client_vip:{vip}",
                )
            )
            break


def triage_bytes(data: bytes, filename: str = "artifact.bin", cfg: Optional[RuntimeConfig] = None) -> TriageResult:
    cfg, cache, allowlist, plugins = _prepare_runtime(cfg)
    bundle = _build_file_bundle(
        data=data,
        filename=filename,
        cfg=cfg,
        cache=cache,
        allowlist=allowlist,
        plugins=plugins,
        parent_id=None,
        relation="root",
        depth=0,
        visited=set(),
    )
    _finalize_client_metadata(bundle, cfg)
    return score_tree(bundle, max_depth=cfg.max_depth, scoring_mode=cfg.scoring_mode)


def triage_indicator(raw_indicator: str, cfg: Optional[RuntimeConfig] = None) -> TriageResult:
    cfg, cache, allowlist, plugins = _prepare_runtime(cfg)
    atype, normalized = classify_indicator(raw_indicator)
    bundle = _build_indicator_bundle(
        atype=atype,
        value=normalized,
        cfg=cfg,
        cache=cache,
        allowlist=allowlist,
        plugins=plugins,
        parent_id=None,
        relation="root",
    )
    _finalize_client_metadata(bundle, cfg)
    return score_tree(bundle, max_depth=cfg.max_depth, scoring_mode=cfg.scoring_mode)


def _build_indicator_bundle(
    *,
    atype: str,
    value: str,
    cfg: RuntimeConfig,
    cache: Optional[LookupCache],
    allowlist: Set[str],
    plugins: PluginManager,
    parent_id: Optional[str],
    relation: str,
) -> ArtifactBundle:
    aid = f"{atype}:{value}"
    bundle = ArtifactBundle(
        artifact_id=aid,
        artifact_type=atype,
        display_name=value[:120],
        parent_id=parent_id,
        relation=relation,
    )
    if value.lower() in allowlist:
        bundle.add_signal(
            Signal(
                signal_id=f"{aid[:16]}:allowlist",
                category="reputation",
                source="known_good_allowlist",
                title="Listed in Local Known-Good Allowlist",
                description="Indicator matched curated local allowlist file.",
                severity=0.80,
                weight=category_weight(atype, "reputation"),
                reliability=source_reliability("known_good_allowlist"),
                direction="benign",
                evidence_ref="local_allowlist",
            )
        )
    if atype in {"url", "domain"}:
        analyze_url_or_domain(bundle, value)
        if cfg.online:
            inspect_tls(bundle, value, cfg)
    if cfg.online:
        run_threat_intel(bundle, cfg, value, cache=cache)
        if not (cfg.vt_api_key or cfg.abusech_auth_key or cfg.abuseipdb_api_key):
            bundle.metadata["ti_key_warning"] = "No external TI API keys set (VT_API_KEY / ABUSECH_AUTH_KEY / ABUSEIPDB_API_KEY). Configure free keys for production initial triage."
    else:
        bundle.metadata["offline_warning"] = "Offline mode: external threat-intel was skipped."
    plugins.run_for(PluginContext(bundle=bundle, data=b"", filename="", indicator=value, cfg=cfg))
    if cfg.use_llm and parent_id is None:
        analyze_with_llm(bundle, f"{atype}: {value}", cfg)
    return bundle


def _build_file_bundle(
    *,
    data: bytes,
    filename: str,
    cfg: RuntimeConfig,
    cache: Optional[LookupCache],
    allowlist: Set[str],
    plugins: PluginManager,
    parent_id: Optional[str],
    relation: str,
    depth: int,
    visited: Set[str],
) -> ArtifactBundle:
    hashes = compute_hashes(data)
    sha256 = hashes["sha256"]
    aid = f"sha256:{sha256}"
    atype, fmt = detect_magic(data, filename)

    bundle = ArtifactBundle(
        artifact_id=aid,
        artifact_type=atype,
        display_name=filename,
        parent_id=parent_id,
        relation=relation,
        metadata={
            **hashes,
            "size_bytes": len(data),
            "detected_format": fmt,
        },
    )

    if sha256 in allowlist:
        bundle.add_signal(
            Signal(
                signal_id=f"{sha256[:12]}:allowlist",
                category="reputation",
                source="known_good_allowlist",
                title="Hash in Local Known-Good Allowlist",
                description="SHA-256 matched curated local allowlist file.",
                severity=0.85,
                weight=category_weight(atype, "reputation"),
                reliability=source_reliability("known_good_allowlist"),
                direction="benign",
                evidence_ref="local_allowlist",
            )
        )

    # Magic bytes / filename spoofing checks
    if extension_mismatch(filename, fmt):
        bundle.add_signal(
            Signal(
                signal_id=f"{sha256[:12]}:ext_mismatch",
                category="anomaly",
                source="magic_bytes",
                title=f"Extension Mismatch (detected '{fmt}')",
                description=f"File '{filename}' has magic bytes matching '{fmt}', which contradicts its extension.",
                severity=0.82,
                weight=category_weight(atype, "anomaly"),
                reliability=source_reliability("magic_bytes"),
                direction="malicious",
                evidence_ref=f"filename:{filename}",
            )
        )
    if has_double_extension(filename):
        bundle.add_signal(
            Signal(
                signal_id=f"{sha256[:12]}:double_ext",
                category="anomaly",
                source="magic_bytes",
                title=f"Suspicious Double Extension: {filename}",
                description="Filename disguises an executable or script behind a benign extension.",
                severity=0.78,
                weight=category_weight(atype, "anomaly"),
                reliability=source_reliability("magic_bytes"),
                direction="malicious",
                evidence_ref=f"filename:{filename}",
            )
        )
    bundle.mark_succeeded("magic_bytes")

    # Cycle protection
    if aid in visited:
        return bundle
    next_visited = set(visited)
    next_visited.add(aid)

    # Core local analyzers
    run_signatures(bundle, data, yara_rules_dir=cfg.yara_rules_dir)
    analyze_entropy(bundle, data)

    llm_snippet = ""
    if atype == "binary":
        if fmt == "pe":
            analyze_pe(bundle, data)
        elif fmt == "elf":
            analyze_elf(bundle, data)
        strings = extract_strings(data, max_strings=200)
        iocs = extract_iocs("\n".join(strings), max_per_type=8)
        bundle.metadata["iocs"] = iocs
        bundle.mark_succeeded("ioc_extraction")
        llm_snippet = "\n".join(strings[:80])

    elif atype == "email":
        attachments, urls, plain_text = analyze_email(bundle, data)
        _check_client_vip_bec(bundle, cfg)
        llm_snippet = plain_text[:2500]
        if depth < cfg.max_depth:
            for att in attachments[: cfg.max_children]:
                child = _build_file_bundle(
                    data=att.data,
                    filename=att.filename,
                    cfg=cfg,
                    cache=cache,
                    allowlist=allowlist,
                    plugins=plugins,
                    parent_id=aid,
                    relation="attachment",
                    depth=depth + 1,
                    visited=next_visited,
                )
                bundle.children.append(child)
            if urls:
                capped_urls = urls[:6]
                with ThreadPoolExecutor(max_workers=min(6, len(capped_urls))) as pool:
                    futures = [
                        pool.submit(
                            _build_indicator_bundle,
                            atype="url",
                            value=u,
                            cfg=cfg,
                            cache=cache,
                            allowlist=allowlist,
                            plugins=plugins,
                            parent_id=aid,
                            relation="embedded_url",
                        )
                        for u in capped_urls
                    ]
                    for fut in futures:
                        bundle.children.append(fut.result())

    elif atype == "pcap":
        parsed = analyze_pcap(bundle, data)
        llm_snippet = (
            f"PCAP summary: {parsed['packets']} packets ({parsed['noise_filtered']} noise filtered), "
            f"domains={parsed['domains'][:10]}, ips={parsed['external_ips'][:10]}, "
            f"http={parsed['http_requests'][:5]}, susp_ports={parsed['suspicious_ports'][:5]}"
        )
        if depth < cfg.max_depth:
            # Enrich top extracted external domains & IPs concurrently
            indicators: list[tuple[str, str, str]] = []
            for d in parsed["domains"][:4]:
                indicators.append(("domain", d, "linked_domain"))
            for ip in parsed["external_ips"][:4]:
                indicators.append(("ip", ip, "linked_ip"))
            if indicators:
                with ThreadPoolExecutor(max_workers=min(6, len(indicators))) as pool:
                    futs = [
                        pool.submit(
                            _build_indicator_bundle,
                            atype=t,
                            value=v,
                            cfg=cfg,
                            cache=cache,
                            allowlist=allowlist,
                            plugins=plugins,
                            parent_id=aid,
                            relation=rel,
                        )
                        for t, v, rel in indicators
                    ]
                    for fut in futs:
                        bundle.children.append(fut.result())

    elif atype == "archive":
        members = extract_archive(
            bundle,
            data,
            filename,
            max_children=cfg.max_children,
            max_member_bytes=cfg.max_member_bytes,
            max_total_bytes=cfg.max_total_bytes,
            password=cfg.archive_password,
        )
        if depth < cfg.max_depth:
            for m in members:
                child = _build_file_bundle(
                    data=m.data,
                    filename=m.filename,
                    cfg=cfg,
                    cache=cache,
                    allowlist=allowlist,
                    plugins=plugins,
                    parent_id=aid,
                    relation="extracted",
                    depth=depth + 1,
                    visited=next_visited,
                )
                bundle.children.append(child)

    elif atype in {"script", "document", "unknown"}:
        text = data.decode("utf-8", errors="ignore")
        extra_text = ""
        if atype == "script":
            extra_text = analyze_script_content(bundle, text)
        elif atype == "document":
            extra_text = analyze_document(bundle, data, fmt)
        combined_text = (text + "\n" + extra_text) if extra_text else text
        iocs = extract_iocs(combined_text, max_per_type=10)
        if any(iocs.values()):
            bundle.metadata["iocs"] = iocs
            bundle.mark_succeeded("ioc_extraction")
            if depth < cfg.max_depth and atype == "script" and iocs["urls"]:
                capped_urls = iocs["urls"][:5]
                with ThreadPoolExecutor(max_workers=min(5, len(capped_urls))) as pool:
                    futures = [
                        pool.submit(
                            _build_indicator_bundle,
                            atype="url",
                            value=u,
                            cfg=cfg,
                            cache=cache,
                            allowlist=allowlist,
                            plugins=plugins,
                            parent_id=aid,
                            relation="embedded_url",
                        )
                        for u in capped_urls
                    ]
                    for fut in futures:
                        bundle.children.append(fut.result())
        else:
            bundle.mark_no_data("ioc_extraction")
        llm_snippet = combined_text[:2500]

    # Run external CLI & custom plugins (always in deep mode, or when online-capable like dig)
    pctx = PluginContext(
        bundle=bundle,
        data=data,
        filename=filename,
        indicator=sha256,
        cfg=cfg,
        extracted_text=llm_snippet,
    )
    if cfg.mode == "deep":
        plugins.run_for(pctx)
    else:
        # In fast initial triage, run lightweight identification (file/pdfinfo/7z/clamscan) and online DNS (dig)
        for plugin in plugins.plugins:
            if plugin.name in {"plugin_file", "plugin_pdfinfo", "plugin_clamscan", "plugin_7z", "plugin_dig"} and plugin.supports(bundle.artifact_type, cfg.online):
                try:
                    plugin.run(pctx)
                except Exception as exc:
                    bundle.mark_failed(plugin.name, str(exc))
    if pctx.extracted_text and pctx.extracted_text != llm_snippet:
        llm_snippet = pctx.extracted_text[:2500]
        # Re-run signature & IOC check on plugin-extracted text (e.g., pdftotext)
        new_iocs = extract_iocs(pctx.extracted_text, max_per_type=10)
        if any(new_iocs.values()):
            bundle.metadata["iocs"] = new_iocs
            bundle.mark_succeeded("ioc_extraction")

    # Offline forensics: multi-layer auto-deobfuscator, categorized binary strings, and MinHash variant clustering
    forensic_text = llm_snippet or (data[:65536].decode("utf-8", errors="ignore") if atype in {"script", "email", "document"} else "")
    forensics = run_offline_forensics(bundle, data, text=forensic_text)
    if forensics.get("decoded_layers"):
        decoded_blob = "\n".join(l["preview"] for l in forensics["decoded_layers"])
        dec_iocs = extract_iocs(decoded_blob)
        cur_iocs = bundle.metadata.setdefault("iocs", {})
        for k in ("urls", "domains", "ips"):
            if dec_iocs.get(k):
                cur_iocs[k] = sorted(set(cur_iocs.get(k) or []) | set(dec_iocs[k]))[:25]
        run_signatures(bundle, decoded_blob.encode("utf-8", errors="ignore"), cfg.yara_rules_dir)

    if parent_id is None and (forensics.get("minhash") or (bundle.metadata.get("binary_profile") or {}).get("imphash")):
        from .storage import HistoryStore

        sims = HistoryStore(cfg.cache_path).find_similar_samples(
            forensics.get("minhash") or [],
            exclude_sha256=sha256,
            imphash=str((bundle.metadata.get("binary_profile") or {}).get("imphash") or ""),
        )
        if sims:
            forensics["similar_samples"] = sims
            top = sims[0]
            if top["similarity"] >= 0.80 and (top["verdict"] == "MALICIOUS" or top.get("feedback_label") == "true_positive"):
                bundle.add_signal(
                    Signal(
                        signal_id=f"{sha256[:12]}:variant_sim",
                        category="static_analysis",
                        source="offline_forensics",
                        title=f"Malware Variant Match ({int(top['similarity'] * 100)}% similar to {top['display_name']})",
                        description=f"Offline {top['match_type']} similarity matched previously confirmed {top['verdict']} sample (history #{top['history_id']}).",
                        severity=0.68,
                        weight=category_weight(atype, "static_analysis"),
                        reliability=0.84,
                        direction="malicious",
                        evidence_ref=f"similarity:history:{top['history_id']}",
                    )
                )

    # Optional online threat intelligence & LLM
    if cfg.online:
        run_threat_intel(bundle, cfg, sha256, cache=cache)
    else:
        bundle.metadata["offline_warning"] = "Offline mode: external threat-intel (VirusTotal, MalwareBazaar, URLhaus, AbuseIPDB, RDAP/TLS) was skipped."
    if cfg.online and not (cfg.vt_api_key or cfg.abusech_auth_key or cfg.abuseipdb_api_key):
        bundle.metadata["ti_key_warning"] = "No external TI API keys set (VT_API_KEY / ABUSECH_AUTH_KEY / ABUSEIPDB_API_KEY). Configure free keys for production initial triage."
    if cfg.use_llm and llm_snippet and parent_id is None:
        analyze_with_llm(bundle, llm_snippet, cfg)

    return bundle
