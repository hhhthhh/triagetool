"""Command-line interface for triagetool (`scan`, `serve`, `config`)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .config import RuntimeConfig
from .enrichment import collect_iocs, format_iocs_csv, format_iocs_defanged_text, format_iocs_stix
from .pipeline import triage_file, triage_indicator
from .reporters import to_html, to_json, to_markdown, to_terminal
from .storage import HistoryStore
from .webhooks import send_webhook_alert


def _build_config(args: argparse.Namespace) -> RuntimeConfig:
    offline = bool(getattr(args, "offline", False))
    online_flag = bool(getattr(args, "online", False))
    # Default is online=True unless --offline is explicitly passed
    online = False if offline else (True if online_flag else True)
    cfg = RuntimeConfig(
        online=online,
        mode=getattr(args, "mode", "triage") or "triage",
        scoring_mode=getattr(args, "scoring_mode", None) or RuntimeConfig().scoring_mode,
        use_llm=bool(getattr(args, "llm", False)),
        archive_password=getattr(args, "archive_password", None) or None,
    )
    client_name = getattr(args, "client", None)
    if client_name:
        prof = HistoryStore(cfg.cache_path).get_client_by_name(client_name)
        if prof:
            cfg.client_profile = prof
        else:
            print(f"Warning: client '{client_name}' not found in local DB; using default profile.", file=sys.stderr)
    if getattr(args, "yara_dir", None):
        cfg.yara_rules_dir = args.yara_dir
    if getattr(args, "allowlist", None):
        cfg.allowlist_path = args.allowlist
    if getattr(args, "llm_model", None):
        cfg.llm_model = args.llm_model
    if getattr(args, "llm_url", None):
        cfg.llm_base_url = args.llm_url
    return cfg


def _record_and_alert(result, cfg: RuntimeConfig, store: Optional[HistoryStore] = None) -> dict:
    rd = result.to_dict()
    client = cfg.client_profile if isinstance(cfg.client_profile, dict) else None
    (store or HistoryStore(cfg.cache_path)).record_scan(
        rd,
        mode=cfg.mode,
        scoring_mode=cfg.scoring_mode,
        client_id=int(client["id"]) if client and client.get("id") else None,
        client_name=str(client.get("name", "")) if client else "",
    )
    if cfg.webhook_url and cfg.online and not (client and client.get("strict_offline")):
        send_webhook_alert(cfg.webhook_url, rd)
    return rd


def _cmd_scan(args: argparse.Namespace) -> int:
    cfg = _build_config(args)
    target = args.target
    p = Path(target)
    if p.is_file():
        result = triage_file(p, cfg)
    else:
        result = triage_indicator(target, cfg)

    rd = _record_and_alert(result, cfg)

    if getattr(args, "response_kit", False):
        from .response_kit import build_response_kit, format_response_kit_text

        kit = build_response_kit(rd)
        output = json.dumps(kit, indent=2) if args.format == "json" else format_response_kit_text(kit)
    elif getattr(args, "export_iocs", None):
        iocs = collect_iocs(rd)
        fmt = args.export_iocs
        if fmt == "csv":
            output = format_iocs_csv(iocs)
        elif fmt == "stix":
            output = format_iocs_stix(iocs, name=result.display_name)
        else:
            output = format_iocs_defanged_text(iocs)
    elif args.format == "json":
        output = to_json(result)
    elif args.format == "md":
        output = to_markdown(result)
    elif args.format == "html":
        output = to_html(result)
    else:
        output = to_terminal(result)

    if args.out:
        Path(args.out).write_text(output, encoding="utf-8")
        print(f"Report written to {args.out}")
    else:
        print(output)
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    from .gui.server import serve_gui

    cfg = _build_config(args)
    serve_gui(host=args.host, port=args.port, default_cfg=cfg, open_browser=not args.no_browser)
    return 0


def _cmd_eval(args: argparse.Namespace) -> int:
    import json

    from .eval import evaluate_from_feedback, evaluate_scoring_mode, format_eval_report

    if getattr(args, "tune", False):
        from .eval import apply_calibration_weights, compute_calibration_suggestions

        cal = compute_calibration_suggestions()
        if getattr(args, "apply", False):
            updates = {s["source"]: s["suggested_reliability"] for s in cal["suggestions"] if s["actionable"]}
            if updates:
                apply_calibration_weights(updates)
                cal["applied"] = updates
        if args.json:
            print(json.dumps(cal, indent=2))
        else:
            print(f"=== Self-Tuning Calibration ({cal['total_labeled']} labeled scans) ===")
            for s in cal["suggestions"]:
                mark = "*" if s["actionable"] else " "
                print(f" {mark} {s['source']:<24} TP={s['tp']} FP={s['fp']}  {s['current_reliability']:.2f} -> {s['suggested_reliability']:.2f} ({s['delta']:+.2f})")
            if not cal["suggestions"]:
                print("  Label scans as True Positive / False Positive first to generate tuning suggestions.")
            if cal.get("applied"):
                print(f"  Applied {len(cal['applied'])} weight update(s) to {cal['weights_path']}")
        return 0

    if getattr(args, "from_feedback", False):
        fb = evaluate_from_feedback()
        if args.json:
            print(json.dumps(fb, indent=2))
        else:
            print(f"=== Analyst Feedback Calibration ({fb['total_labeled']} labeled scans) ===")
            print(f"  True Positives:  {fb['true_positives']} (median risk: {fb['tp_median_risk']})")
            print(f"  False Positives: {fb['false_positives']} (median risk: {fb['fp_median_risk']})")
            prec = f"{fb['precision']*100:.1f}%" if fb["precision"] is not None else "n/a"
            print(f"  Precision:       {prec}")
        return 0

    if args.compare:
        a = evaluate_scoring_mode("bayesian_linear", mode=args.mode)
        b = evaluate_scoring_mode("noisy_or", mode=args.mode)
        if args.json:
            print(json.dumps({"bayesian_linear": a, "noisy_or": b}, indent=2))
        else:
            print(format_eval_report(a))
            print()
            print(format_eval_report(b))
        return 0

    summary = evaluate_scoring_mode(args.scoring_mode, mode=args.mode)
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(format_eval_report(summary))
    return 0


def _cmd_scan_dir(args: argparse.Namespace) -> int:
    import json

    cfg = _build_config(args)
    store = HistoryStore(cfg.cache_path)
    d = Path(args.directory)
    if not d.is_dir():
        print(f"Not a directory: {d}", file=sys.stderr)
        return 2
    files = sorted(p for p in d.iterdir() if p.is_file())[: args.limit]
    results = []
    for p in files:
        res = triage_file(p, cfg)
        _record_and_alert(res, cfg, store=store)
        results.append(res)
    results.sort(key=lambda r: r.risk_score, reverse=True)
    if args.format == "json":
        print(json.dumps([r.to_dict() for r in results], indent=2))
    else:
        print(f"{'RISK':>5}  {'CONF':>4}  {'VERDICT':<11}  {'TYPE':<9}  NAME")
        print("-" * 72)
        for r in results:
            print(f"{r.risk_score:5.2f}  {r.confidence*100:3.0f}%  {r.verdict:<11}  {r.artifact_type:<9}  {r.display_name}")
    return 0


def _cmd_watch(args: argparse.Namespace) -> int:
    import time

    cfg = _build_config(args)
    store = HistoryStore(cfg.cache_path)
    folder = Path(args.directory)
    if not folder.is_dir():
        print(f"Not a directory: {folder}", file=sys.stderr)
        return 2
    seen = {p.name for p in folder.iterdir() if p.is_file()}
    print(f"Watching {folder} for new files (interval={args.interval}s, Ctrl+C to stop)...")
    try:
        while True:
            entries = sorted(p for p in folder.iterdir() if p.is_file())
            # Prune deleted filenames so `seen` stays bounded and re-dropped filenames are scanned
            seen &= {p.name for p in entries}
            for p in entries:
                if p.name in seen:
                    continue
                seen.add(p.name)
                try:
                    res = triage_file(p, cfg)
                    _record_and_alert(res, cfg, store=store)
                    print(f"[{res.verdict}] {p.name} ({res.artifact_type}) Risk={res.risk_score:.2f} Conf={res.confidence*100:.0f}%")
                except Exception as exc:
                    print(f"[ERROR] {p.name}: {exc}", file=sys.stderr)
            time.sleep(max(1, int(args.interval)))
    except KeyboardInterrupt:
        print("\nStopped watch.")
    return 0


def _cmd_detonate(args: argparse.Namespace) -> int:
    import json

    from .sandbox import detonate_auto

    cfg = _build_config(args)
    p = Path(args.file)
    if not p.is_file():
        print(f"File not found: {p}", file=sys.stderr)
        return 2
    data = p.read_bytes()
    report = detonate_auto(
        data,
        p.name,
        cfg,
        engine=args.engine,
        timeout=args.timeout,
        auto_provision=bool(args.auto_provision),
        capture_pcap=bool(args.pcap),
    )
    print(json.dumps(report, indent=2))
    return 0


def _cmd_sandbox(args: argparse.Namespace) -> int:
    import json

    from .sandbox import provision_sandbox_image, sandbox_status

    cfg = RuntimeConfig()
    if args.sandbox_action == "status":
        st = sandbox_status(cfg)
        if args.json:
            print(json.dumps(st, indent=2))
        else:
            print(f"triagetool v{__version__} — Local Sandbox Readiness")
            print("-" * 60)
            print(f"  Docker daemon:            {'running (' + st['docker_version'] + ')' if st['docker_running'] else 'not running'}")
            print(f"  Multi-arch Linux image:   {'READY' if st['linux_image_ready'] else 'not built'} ({st['linux_image']})")
            print(f"  Windows Wine image:       {'READY' if st['wine_image_ready'] else 'not built'} ({st['wine_image']})")
            print(f"  Zero-egress PCAP image:   {'READY' if st['pcap_image_ready'] else 'not built'} ({st['pcap_image']})")
            print(f"  QEMU/KVM installed:       {'yes' if st['qemu_installed'] else 'no'} (KVM: {'yes' if st['kvm_available'] else 'no'})")
            print(f"  QEMU Windows .qcow2:      {'configured' if st['qemu_windows_configured'] else 'not set'}")
            print(f"  QEMU Linux .qcow2:        {'configured' if st['qemu_linux_configured'] else 'not set'}")
        return 0

    targets = ["linux", "wine", "pcap"] if args.target == "all" else [args.target]
    for kind in targets:
        print(f"Building hardened sandbox image ({kind})... this may take a few minutes on first run.")
        res = provision_sandbox_image(kind)
        print(f"  ✓ Ready: {res['image']}")
    return 0


def _cmd_plugins(_args: argparse.Namespace) -> int:
    from .plugins import PluginManager

    pm = PluginManager()
    print(f"triagetool v{__version__} — Tool Plugins")
    print("-" * 60)
    for info in pm.status():
        state = "INSTALLED" if info["available"] else "MISSING  "
        types = ",".join(info["artifact_types"])
        online_tag = " [online]" if info["requires_online"] else ""
        print(f"  [{state}] {info['name']:<18} ({types}){online_tag}")
        print(f"             {info['description']}")
        if not info["available"] and info["install_hint"]:
            print(f"             install: {info['install_hint']}")
    return 0


def _cmd_config(_args: argparse.Namespace) -> int:
    from .plugins import PluginManager

    cfg = RuntimeConfig()
    pm = PluginManager()
    installed = sum(1 for p in pm.status() if p["available"])
    total = len(pm.status())
    print(f"triagetool v{__version__}")
    print("Optional free integrations status:")
    print(f"  MalwareBazaar / URLhaus key (ABUSECH_AUTH_KEY): {'set' if cfg.abusech_auth_key else 'not set (public/optional)'}")
    print(f"  VirusTotal key (VT_API_KEY):                    {'set' if cfg.vt_api_key else 'not set'}")
    print(f"  AbuseIPDB key (ABUSEIPDB_API_KEY):              {'set' if cfg.abuseipdb_api_key else 'not set'}")
    print(f"  RDAP domain age check:                          ready (no key needed)")
    print(f"  TLS certificate check:                          ready (no key needed, --online)")
    print(f"  CLI tool plugins:                               {installed}/{total} installed (run `plugins` for details)")
    print(f"  External YARA rules (TRIAGETOOL_YARA_DIR):      {cfg.yara_rules_dir or 'not set (using built-in rules)'}")
    print(f"  Local allowlist (TRIAGETOOL_ALLOWLIST):         {cfg.allowlist_path or 'not set'}")
    print(f"  LLM endpoint (LLM_BASE_URL / LLM_MODEL):        {cfg.llm_base_url} / {cfg.llm_model}")
    print(f"  Cache DB:                                       {cfg.cache_path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="triagetool",
        description="Artifact-agnostic cybersecurity triage engine (CLI & local Web GUI).",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # scan
    p_scan = sub.add_parser("scan", help="Triage a file, hash, URL, domain, or IP (online-first by default).")
    p_scan.add_argument("target", help="Path to file, or a hash / URL / domain / IP indicator.")
    p_scan.add_argument("--format", choices=("text", "json", "md", "html"), default="text", help="Output format.")
    p_scan.add_argument("--export-iocs", choices=("text", "csv", "stix"), help="Export defanged IOCs instead of full report.")
    p_scan.add_argument("--response-kit", action="store_true", help="Output Respond & Hunt kit (Playbook, Client Email, KQL, SPL, M365, YARA, Sigma).")
    p_scan.add_argument("--archive-password", help="Password for encrypted zip archives (e.g. 'infected').")
    p_scan.add_argument("--client", help="Client workspace name (enforces VIP BEC, allowlist & offline policy).")
    p_scan.add_argument("--out", help="Write report to a file instead of stdout.")
    p_scan.add_argument("--mode", choices=("triage", "deep"), default="triage", help="'triage' = online-first initial triage; 'deep' = full local static & CLI plugin investigation.")
    p_scan.add_argument("--scoring-mode", choices=("bayesian_linear", "noisy_or"), help="Override scoring algorithm.")
    p_scan.add_argument("--online", action="store_true", help="Enable external threat-intel lookups (now ON by default).")
    p_scan.add_argument("--offline", action="store_true", help="Disable external threat-intel lookups (local-only investigation).")
    p_scan.add_argument("--llm", action="store_true", help="Enable optional local/free LLM semantic analysis.")
    p_scan.add_argument("--llm-url", help="Override LLM_BASE_URL (default: Ollama http://127.0.0.1:11434).")
    p_scan.add_argument("--llm-model", help="Override LLM_MODEL (default: llama3.2).")
    p_scan.add_argument("--yara-dir", help="Directory containing external .yar/.yara rules.")
    p_scan.add_argument("--allowlist", help="Path to newline-separated known-good SHA-256/indicator allowlist.")
    p_scan.set_defaults(func=_cmd_scan)

    # serve (GUI)
    p_serve = sub.add_parser("serve", help="Launch the local web GUI.")
    default_host = os.environ.get("TRIAGETOOL_HOST", "127.0.0.1")
    try:
        default_port = int(os.environ.get("TRIAGETOOL_PORT", "8765"))
    except ValueError:
        default_port = 8765
    p_serve.add_argument("--host", default=default_host, help="Bind address (default: 127.0.0.1 or TRIAGETOOL_HOST).")
    p_serve.add_argument("--port", type=int, default=default_port, help="Port (default: 8765 or TRIAGETOOL_PORT).")
    p_serve.add_argument("--no-browser", action="store_true", help="Do not auto-open the browser.")
    p_serve.add_argument("--online", action="store_true", help="Default GUI toggle for online lookups (ON by default).")
    p_serve.add_argument("--offline", action="store_true", help="Default GUI toggle to offline mode.")
    p_serve.add_argument("--mode", choices=("triage", "deep"), default="triage", help="Default GUI scan mode.")
    p_serve.add_argument("--llm", action="store_true", help="Default GUI toggle for LLM analysis.")
    p_serve.set_defaults(func=_cmd_serve)

    # config
    p_cfg = sub.add_parser("config", help="Show integration and environment status.")
    p_cfg.set_defaults(func=_cmd_config)

    # plugins
    p_plg = sub.add_parser("plugins", help="List detected CLI and custom tool plugins.")
    p_plg.set_defaults(func=_cmd_plugins)

    # eval
    p_eval = sub.add_parser("eval", help="Run balanced all-artifact scoring benchmark.")
    p_eval.add_argument("--scoring-mode", choices=("bayesian_linear", "noisy_or"), default="bayesian_linear")
    p_eval.add_argument("--mode", choices=("triage", "deep"), default="triage")
    p_eval.add_argument("--compare", action="store_true", help="Compare bayesian_linear vs noisy_or side-by-side.")
    p_eval.add_argument("--from-feedback", action="store_true", help="Evaluate precision/scores from recorded analyst TP/FP feedback.")
    p_eval.add_argument("--tune", action="store_true", help="Compute suggested per-source reliability weight adjustments from TP/FP feedback.")
    p_eval.add_argument("--apply", action="store_true", help="With --tune, apply actionable weight adjustments to scoring_weights.json.")
    p_eval.add_argument("--json", action="store_true", help="Output JSON.")
    p_eval.set_defaults(func=_cmd_eval)

    # scan-dir
    p_dir = sub.add_parser("scan-dir", help="Batch triage all files in a directory (sorted highest risk first).")
    p_dir.add_argument("directory", help="Directory to scan.")
    p_dir.add_argument("--limit", type=int, default=50, help="Max files to scan (default: 50).")
    p_dir.add_argument("--format", choices=("text", "json"), default="text")
    p_dir.add_argument("--mode", choices=("triage", "deep"), default="triage")
    p_dir.add_argument("--scoring-mode", choices=("bayesian_linear", "noisy_or"))
    p_dir.add_argument("--offline", action="store_true")
    p_dir.add_argument("--online", action="store_true")
    p_dir.add_argument("--llm", action="store_true")
    p_dir.add_argument("--client", help="Client workspace name.")
    p_dir.set_defaults(func=_cmd_scan_dir)

    # watch
    p_watch = sub.add_parser("watch", help="Watch a directory and auto-triage new files.")
    p_watch.add_argument("directory", help="Directory to watch.")
    p_watch.add_argument("--interval", type=int, default=3, help="Poll interval in seconds (default: 3).")
    p_watch.add_argument("--mode", choices=("triage", "deep"), default="triage")
    p_watch.add_argument("--scoring-mode", choices=("bayesian_linear", "noisy_or"))
    p_watch.add_argument("--offline", action="store_true")
    p_watch.add_argument("--online", action="store_true")
    p_watch.add_argument("--llm", action="store_true")
    p_watch.add_argument("--archive-password", help="Optional password for encrypted zips.")
    p_watch.add_argument("--client", help="Client workspace name.")
    p_watch.set_defaults(func=_cmd_watch)

    # detonate
    p_det = sub.add_parser("detonate", help="Opt-in manual sandbox detonation (auto-detects OS/arch: Multi-Arch Docker, Wine, QEMU/KVM, or Cloud).")
    p_det.add_argument("file", help="Path to sample file.")
    p_det.add_argument("--engine", choices=("auto", "docker", "wine", "qemu", "hybrid_analysis", "hatching_triage"), default="auto")
    p_det.add_argument("--timeout", type=int, default=None, help="Detonation timeout in seconds.")
    p_det.add_argument("--auto-provision", action="store_true", help="Automatically build missing local sandbox Docker image.")
    p_det.add_argument("--pcap", action="store_true", help="Capture zero-egress PCAP (Wireshark-ready) via isolated sinkhole.")
    p_det.set_defaults(func=_cmd_detonate)

    # sandbox
    p_sb = sub.add_parser("sandbox", help="Inspect or build hardened local sandbox images (Multi-Arch Linux, Wine & PCAP).")
    p_sb.add_argument("sandbox_action", choices=("status", "setup"), help="'status' shows readiness; 'setup' builds images.")
    p_sb.add_argument("target", nargs="?", choices=("linux", "wine", "pcap", "all"), default="all", help="Image target for setup (default: all).")
    p_sb.add_argument("--json", action="store_true", help="Output JSON for status.")
    p_sb.set_defaults(func=_cmd_sandbox)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
