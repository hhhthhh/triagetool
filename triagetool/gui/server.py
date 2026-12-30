"""Pure-stdlib ThreadingHTTPServer powering the triagetool local Web GUI and JSON API."""

from __future__ import annotations

import base64
import json
import os
import re
import signal
import threading
import urllib.parse
import webbrowser
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Optional

from .. import __version__
from ..config import USER_CONFIG_PATH, RuntimeConfig, save_user_config
from ..enrichment import (
    collect_iocs,
    format_iocs_csv,
    format_iocs_defanged_text,
    format_iocs_stix,
    map_mitre_techniques,
)
from ..jobs import JobManager
from ..misp import push_to_misp_event
from ..pipeline import triage_bytes, triage_indicator
from ..reporters import to_case_brief_html, to_client_summary_html, to_html, to_markdown
from ..response_kit import build_response_kit
from ..storage import HistoryStore
from ..webhooks import send_webhook_alert

STATIC_DIR = Path(__file__).parent / "static"
MAX_UPLOAD_BYTES = 50 * 1024 * 1024  # 50 MB upload cap


def _rehydrate_report_dict(rd: dict, store: HistoryStore, hid: Optional[int], cid: Optional[int] = None) -> dict:
    iocs = collect_iocs(rd)
    corrs = store.find_correlations(rd, exclude_history_id=hid, current_client_id=cid)
    return {
        "result": rd,
        "markdown": to_markdown(rd),
        "html": to_html(rd),
        "history_id": hid,
        "iocs": iocs,
        "iocs_defanged": format_iocs_defanged_text(iocs),
        "iocs_csv": format_iocs_csv(iocs),
        "iocs_stix": format_iocs_stix(iocs, name=str(rd.get("display_name") or "artifact")),
        "mitre": map_mitre_techniques(rd),
        "response_kit": build_response_kit(rd),
        "correlations": corrs,
        "cross_client_hit": any(c.get("cross_client") for c in corrs),
    }


def _enrich_payload(result, store: HistoryStore, cfg: RuntimeConfig, *, history_id: Optional[int] = None) -> dict:
    rd = result.to_dict()
    client = cfg.client_profile if isinstance(cfg.client_profile, dict) else None
    cid = int(client["id"]) if client and client.get("id") else None
    cname = str(client.get("name", "")) if client else ""
    hid = history_id
    if hid:
        prev = store.get_report(hid)
        prev_sb = (prev or {}).get("metadata", {}).get("sandbox_report") if isinstance(prev, dict) else None
        if prev_sb and not (rd.get("metadata") or {}).get("sandbox_report"):
            from ..sandbox import apply_sandbox_to_result_dict

            rd = apply_sandbox_to_result_dict(rd, prev_sb, scoring_mode=cfg.scoring_mode)
    if not (hid and store.update_scan(hid, rd, mode=cfg.mode, scoring_mode=cfg.scoring_mode)):
        hid = store.record_scan(rd, mode=cfg.mode, scoring_mode=cfg.scoring_mode, client_id=cid, client_name=cname)
    if cfg.webhook_url and cfg.online and not (client and client.get("strict_offline")):
        send_webhook_alert(cfg.webhook_url, rd)
    return _rehydrate_report_dict(rd, store, hid, cid)


def _make_handler(base_cfg: RuntimeConfig):
    store = HistoryStore(base_cfg.cache_path)
    jobs = JobManager()
    cfg_lock = threading.Lock()

    class TriageHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            # Keep server output concise
            pass

        def _send_json(self, payload: dict, status: int = 200) -> None:
            raw = json.dumps(payload).encode("utf-8")
            try:
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            except (BrokenPipeError, ConnectionResetError):
                # Client navigated away or refreshed while analysis was still running
                return

        def _read_json(self) -> dict:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > (MAX_UPLOAD_BYTES * 2):
                raise ValueError("Invalid or oversized request body")
            return json.loads(self.rfile.read(length).decode("utf-8"))

        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)

            if path in ("/health", "/api/health"):
                self._send_json({"status": "ok", "version": __version__})
                return

            if path in ("/", "/index.html", "/styles.css", "/app.js"):
                fname = "index.html" if path in ("/", "/index.html") else path.lstrip("/")
                ctype = (
                    "text/css; charset=utf-8" if fname.endswith(".css") else
                    "application/javascript; charset=utf-8" if fname.endswith(".js") else
                    "text/html; charset=utf-8"
                )
                fp = STATIC_DIR / fname
                if not fp.is_file():
                    self._send_json({"error": "Not found"}, status=404)
                    return
                body = fp.read_bytes()
                try:
                    self.send_response(200)
                    self.send_header("Content-Type", ctype)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    pass
                return

            if path.startswith("/api/jobs/"):
                jid = path.split("/")[-1]
                job = jobs.get(jid)
                if not job:
                    self._send_json({"error": "Job not found"}, status=404)
                    return
                self._send_json(job)
                return

            if path == "/api/cases":
                cid_raw = (qs.get("client_id") or [""])[0].strip()
                cid = int(cid_raw) if cid_raw.isdigit() else None
                self._send_json({"cases": store.list_cases(client_id=cid)})
                return

            if path.startswith("/api/cases/") and path.endswith("/raw"):
                parts = [p for p in path.split("/") if p]
                if len(parts) == 6 and parts[3] == "events" and parts[2].isdigit() and parts[4].isdigit():
                    ev = store.get_case_event(int(parts[2]), int(parts[4]))
                    if not ev:
                        self._send_json({"error": "Event not found"}, status=404)
                        return
                    try:
                        pretty = json.dumps(json.loads(ev.get("raw_json") or "{}"), indent=2).encode("utf-8")
                    except json.JSONDecodeError:
                        pretty = str(ev.get("raw_json") or "{}").encode("utf-8", errors="replace")
                    try:
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json; charset=utf-8")
                        if (qs.get("download") or [""])[0] in {"1", "true", "yes"}:
                            rule_slug = re.sub(r"[^A-Za-z0-9._-]", "_", str(ev.get("rule_id") or "event"))
                            fname = f"wazuh_case{parts[2]}_event{parts[4]}_rule{rule_slug}.json"
                            self.send_header("Content-Disposition", f'attachment; filename="{fname}"')
                        self.send_header("Content-Length", str(len(pretty)))
                        self.end_headers()
                        self.wfile.write(pretty)
                    except (BrokenPipeError, ConnectionResetError):
                        pass
                    return
                self._send_json({"error": "Invalid event route"}, status=400)
                return

            if path.startswith("/api/cases/") and path.endswith("/evidence.zip"):
                from ..evidence import build_case_evidence_zip

                cid_str = path.split("/")[-2]
                if not cid_str.isdigit():
                    self._send_json({"error": "Invalid case id"}, status=400)
                    return
                case = store.get_case(int(cid_str))
                if not case:
                    self._send_json({"error": "Case not found"}, status=404)
                    return
                zbytes, zname = build_case_evidence_zip(case)
                try:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/zip")
                    self.send_header("Content-Disposition", f'attachment; filename="{zname}"')
                    self.send_header("Content-Length", str(len(zbytes)))
                    self.end_headers()
                    self.wfile.write(zbytes)
                except (BrokenPipeError, ConnectionResetError):
                    pass
                return

            if path.startswith("/api/cases/") and path.endswith("/brief"):
                try:
                    case_id = int(path.split("/")[-2])
                except ValueError:
                    self._send_json({"error": "Invalid case id"}, status=400)
                    return
                case = store.get_case(case_id)
                if not case:
                    self._send_json({"error": "Case not found"}, status=404)
                    return
                html_out = to_case_brief_html(case).encode("utf-8")
                try:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(html_out)))
                    self.end_headers()
                    self.wfile.write(html_out)
                except (BrokenPipeError, ConnectionResetError):
                    pass
                return

            if path.startswith("/api/cases/"):
                try:
                    case_id = int(path.split("/")[-1])
                except ValueError:
                    self._send_json({"error": "Invalid case id"}, status=400)
                    return
                case = store.get_case(case_id)
                if not case:
                    self._send_json({"error": "Case not found"}, status=404)
                    return
                self._send_json({"case": case})
                return

            if path == "/api/calibration":
                from ..eval import compute_calibration_suggestions

                self._send_json(compute_calibration_suggestions(store.path))
                return

            if path == "/api/clients":
                self._send_json({"clients": store.list_clients()})
                return

            if path.startswith("/api/clients/") and path.endswith("/summary"):
                parts = path.strip("/").split("/")
                try:
                    cid = int(parts[2])
                except (IndexError, ValueError):
                    self._send_json({"error": "Invalid client id"}, status=400)
                    return
                client = store.get_client(cid) if cid > 0 else {"name": "All Clients"}
                if not client:
                    self._send_json({"error": "Client not found"}, status=404)
                    return
                items = store.list_history(limit=200, client_id=cid if cid > 0 else None)
                html_out = to_client_summary_html(client["name"], items).encode("utf-8")
                try:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(html_out)))
                    self.end_headers()
                    self.wfile.write(html_out)
                except (BrokenPipeError, ConnectionResetError):
                    pass
                return

            if path == "/api/history":
                cid_raw = (qs.get("client_id") or [""])[0].strip()
                cid = int(cid_raw) if cid_raw.isdigit() else None
                q = (qs.get("q") or [""])[0]
                verdict = (qs.get("verdict") or [""])[0]
                self._send_json({"items": store.list_history(limit=80, client_id=cid, query=q, verdict=verdict)})
                return

            if path.startswith("/api/history/") and path.endswith("/evidence.zip"):
                from ..evidence import build_scan_evidence_zip

                hid_str = path.split("/")[-2]
                if not hid_str.isdigit():
                    self._send_json({"error": "Invalid history id"}, status=400)
                    return
                report = store.get_report(int(hid_str))
                if not report:
                    self._send_json({"error": "Not found"}, status=404)
                    return
                zbytes, zname = build_scan_evidence_zip(report)
                try:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/zip")
                    self.send_header("Content-Disposition", f'attachment; filename="{zname}"')
                    self.send_header("Content-Length", str(len(zbytes)))
                    self.end_headers()
                    self.wfile.write(zbytes)
                except (BrokenPipeError, ConnectionResetError):
                    pass
                return

            if path.startswith("/api/history/"):
                try:
                    hid = int(path.split("/")[-1])
                except ValueError:
                    self._send_json({"error": "Invalid history id"}, status=400)
                    return
                report = store.get_report(hid)
                if not report:
                    self._send_json({"error": "Not found"}, status=404)
                    return
                self._send_json(_rehydrate_report_dict(report, store, hid))
                return

            if path.startswith("/api/sandbox/pcap/"):
                from ..sandbox import get_pcap_path

                pcap_id = path.split("/")[-1].strip()
                p = get_pcap_path(pcap_id)
                if not p:
                    self._send_json({"error": "PCAP not found"}, status=404)
                    return
                raw_pcap = p.read_bytes()
                fname = re.sub(r"[^A-Za-z0-9._-]", "_", (qs.get("name") or [f"{pcap_id}.pcap"])[0]) or f"{pcap_id}.pcap"
                if not fname.endswith(".pcap"):
                    fname += ".pcap"
                try:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/vnd.tcpdump.pcap")
                    self.send_header("Content-Disposition", f'attachment; filename="{fname}"')
                    self.send_header("Content-Length", str(len(raw_pcap)))
                    self.end_headers()
                    self.wfile.write(raw_pcap)
                except (BrokenPipeError, ConnectionResetError):
                    pass
                return

            if path == "/api/status":
                from ..plugins import PluginManager
                from ..sandbox import sandbox_status

                pm = PluginManager()
                plugin_list = pm.status()
                with cfg_lock:
                    snap = replace(base_cfg)
                self._send_json({
                    "version": __version__,
                    "defaults": {
                        "online": snap.online,
                        "mode": snap.mode,
                        "scoring_mode": snap.scoring_mode,
                        "llm": bool(snap.use_llm or snap.llm_api_key),
                    },
                    "integrations": {
                        "virustotal": bool(snap.vt_api_key),
                        "abuseipdb": bool(snap.abuseipdb_api_key),
                        "abusech_key": bool(snap.abusech_auth_key),
                        "otx": bool(snap.otx_api_key),
                        "urlscan": bool(snap.urlscan_api_key),
                        "hybrid_analysis": bool(snap.hybrid_analysis_api_key),
                        "hatching_triage": bool(snap.triage_api_key),
                        "misp": bool(snap.misp_url and snap.misp_api_key),
                        "misp_url": snap.misp_url or "",
                        "webhook": bool(snap.webhook_url),
                        "llm_api_key": bool(snap.llm_api_key),
                        "rdap": True,
                        "tls": True,
                        "yara_dir": snap.yara_rules_dir or None,
                        "llm_provider": snap.llm_provider,
                        "llm_base_url": snap.llm_base_url,
                        "llm_model": snap.llm_model,
                        "qemu_windows_image": snap.qemu_windows_image or "",
                        "qemu_linux_image": snap.qemu_linux_image or "",
                        "config_path": str(USER_CONFIG_PATH),
                    },
                    "sandbox": sandbox_status(snap),
                    "plugins": plugin_list,
                })
                return

            self._send_json({"error": "Not found"}, status=404)

        def _origin_allowed(self) -> bool:
            origin = (self.headers.get("Origin") or "").strip().lower().rstrip("/")
            if not origin:
                return True
            host = (self.headers.get("Host") or "").strip().lower()
            if host and origin in {f"http://{host}", f"https://{host}"}:
                return True
            extra_raw = os.environ.get("TRIAGETOOL_ALLOWED_ORIGINS", "")
            if extra_raw:
                allowed = {o.strip().lower().rstrip("/") for o in extra_raw.split(",") if o.strip()}
                if origin in allowed:
                    return True
            return origin in {"http://127.0.0.1", "http://localhost"} or origin.startswith(("http://127.0.0.1:", "http://localhost:"))

        def do_DELETE(self) -> None:  # noqa: N802
            if not self._origin_allowed():
                self._send_json({"error": "Cross-origin request blocked"}, status=403)
                return
            try:
                parsed = urllib.parse.urlparse(self.path)
                path = parsed.path
                qs = urllib.parse.parse_qs(parsed.query)
                if path == "/api/history":
                    cid_raw = (qs.get("client_id") or [""])[0].strip()
                    cid = int(cid_raw) if cid_raw.isdigit() else None
                    deleted = store.clear_history(client_id=cid)
                    self._send_json({"ok": True, "deleted": deleted})
                    return
                if path.startswith("/api/cases/"):
                    parts = [p for p in path.split("/") if p]
                    if len(parts) == 3 and parts[2].isdigit():
                        ok = store.delete_case(int(parts[2]))
                        self._send_json({"ok": ok})
                        return
                    if len(parts) == 5 and parts[3] == "scans" and parts[2].isdigit() and parts[4].isdigit():
                        ok = store.remove_scan_from_case(int(parts[2]), int(parts[4]))
                        self._send_json({"ok": ok, "case": store.get_case(int(parts[2]))})
                        return
                    if len(parts) == 5 and parts[3] == "assets" and parts[2].isdigit() and parts[4].isdigit():
                        c = store.delete_case_asset(int(parts[2]), int(parts[4]))
                        self._send_json({"ok": bool(c), "case": c})
                        return
                    if len(parts) == 5 and parts[3] == "timeline" and parts[2].isdigit() and parts[4].isdigit():
                        c = store.delete_case_timeline_event(int(parts[2]), int(parts[4]))
                        self._send_json({"ok": bool(c), "case": c})
                        return
                    if len(parts) == 5 and parts[3] == "tasks" and parts[2].isdigit() and parts[4].isdigit():
                        c = store.delete_case_task(int(parts[2]), int(parts[4]))
                        self._send_json({"ok": bool(c), "case": c})
                        return
                    if len(parts) == 5 and parts[3] == "events" and parts[2].isdigit() and parts[4].isdigit():
                        c = store.delete_case_event(int(parts[2]), int(parts[4]))
                        self._send_json({"ok": bool(c), "case": c})
                        return
                    self._send_json({"error": "Invalid case id"}, status=400)
                    return
                if path.startswith("/api/clients/"):
                    cid = int(path.split("/")[-1])
                    ok = store.delete_client(cid)
                    self._send_json({"ok": ok})
                    return
                self._send_json({"error": "Not found"}, status=404)
            except Exception as exc:
                self._send_json({"error": str(exc)}, status=400)

        def do_POST(self) -> None:  # noqa: N802
            if not self._origin_allowed():
                self._send_json({"error": "Cross-origin request blocked"}, status=403)
                return
            try:
                body = self._read_json()
                client_profile = None
                raw_cid = body.get("client_id")
                if raw_cid not in (None, "", 0, "0"):
                    try:
                        client_profile = store.get_client(int(raw_cid))
                    except (ValueError, TypeError):
                        client_profile = None

                with cfg_lock:
                    raw_sm = str(body.get("scoring_mode", base_cfg.scoring_mode))
                    cfg = replace(
                        base_cfg,
                        online=bool(body.get("online", base_cfg.online)),
                        mode=str(body.get("mode", base_cfg.mode)) if str(body.get("mode", base_cfg.mode)) in {"triage", "deep"} else "triage",
                        scoring_mode=raw_sm if raw_sm in {"bayesian_linear", "noisy_or"} else base_cfg.scoring_mode,
                        use_llm=bool(body.get("llm", base_cfg.use_llm)),
                        archive_password=str(body.get("archive_password", "") or "").strip() or None,
                        client_profile=client_profile,
                    )

                if self.path == "/api/cases":
                    title = str(body.get("title", "")).strip()
                    if not title:
                        self._send_json({"error": "Case title is required"}, status=400)
                        return
                    cid = int(client_profile["id"]) if client_profile and client_profile.get("id") else None
                    cname = str(client_profile.get("name", "")) if client_profile else ""
                    hids = [int(x) for x in (body.get("history_ids") or []) if str(x).isdigit()]
                    case = store.create_case(
                        title,
                        client_id=cid,
                        client_name=cname,
                        severity=str(body.get("severity") or "MEDIUM"),
                        status=str(body.get("status") or "OPEN"),
                        notes=str(body.get("notes") or ""),
                        history_ids=hids,
                        lead_analyst=str(body.get("lead_analyst") or ""),
                        template=str(body.get("template") or ""),
                    )
                    self._send_json({"ok": True, "case": case, "cases": store.list_cases()})
                    return

                if self.path.startswith("/api/cases/"):
                    parts = [p for p in self.path.split("/") if p]
                    if len(parts) < 3 or not parts[2].isdigit():
                        self._send_json({"error": "Invalid case id"}, status=400)
                        return
                    case_id = int(parts[2])
                    if len(parts) == 4 and parts[3] == "scans":
                        hid = body.get("history_id")
                        if not str(hid or "").isdigit():
                            self._send_json({"error": "history_id is required"}, status=400)
                            return
                        ok = store.add_scan_to_case(case_id, int(hid))
                        self._send_json({"ok": ok, "case": store.get_case(case_id)})
                        return
                    if len(parts) == 5 and parts[3] == "assets" and parts[4] == "autodetect":
                        c, added = store.auto_detect_case_assets(case_id)
                        self._send_json({"ok": bool(c), "added": added, "case": c})
                        return
                    if len(parts) == 4 and parts[3] == "assets":
                        ident = str(body.get("identifier", "")).strip()
                        if not ident:
                            self._send_json({"error": "identifier is required"}, status=400)
                            return
                        c = store.add_case_asset(
                            case_id,
                            ident,
                            asset_type=str(body.get("asset_type") or "host"),
                            criticality=str(body.get("criticality") or "standard"),
                            privilege=str(body.get("privilege") or "standard"),
                            containment_status=str(body.get("containment_status") or "uncontained"),
                            notes=str(body.get("notes") or ""),
                        )
                        if not c:
                            self._send_json({"error": "Case not found"}, status=404)
                            return
                        self._send_json({"ok": True, "case": c})
                        return
                    if len(parts) == 5 and parts[3] == "assets" and parts[4].isdigit():
                        c = store.update_case_asset(
                            case_id,
                            int(parts[4]),
                            containment_status=body.get("containment_status"),
                            criticality=body.get("criticality"),
                            privilege=body.get("privilege"),
                            notes=body.get("notes"),
                        )
                        self._send_json({"ok": bool(c), "case": c})
                        return
                    if len(parts) == 4 and parts[3] == "timeline":
                        title = str(body.get("title", "")).strip()
                        if not title:
                            self._send_json({"error": "Event title is required"}, status=400)
                            return
                        c = store.add_case_timeline_event(
                            case_id,
                            title,
                            phase=str(body.get("phase") or "note"),
                            details=str(body.get("details") or ""),
                            event_time=body.get("event_time"),
                            actor=str(body.get("actor") or "analyst"),
                        )
                        if not c:
                            self._send_json({"error": "Case not found"}, status=404)
                            return
                        self._send_json({"ok": True, "case": c})
                        return
                    if len(parts) == 4 and parts[3] == "playbook":
                        tpl = str(body.get("template") or "").strip()
                        c = store.apply_case_playbook_template(case_id, tpl)
                        if not c:
                            self._send_json({"error": "Unknown playbook template or case not found"}, status=400)
                            return
                        self._send_json({"ok": True, "case": c})
                        return
                    if len(parts) == 4 and parts[3] == "tasks":
                        title = str(body.get("title", "")).strip()
                        if not title:
                            self._send_json({"error": "Task title is required"}, status=400)
                            return
                        c = store.add_case_task(
                            case_id,
                            title,
                            phase=str(body.get("phase") or "containment"),
                            owner=str(body.get("owner") or ""),
                        )
                        if not c:
                            self._send_json({"error": "Case not found"}, status=404)
                            return
                        self._send_json({"ok": True, "case": c})
                        return
                    if len(parts) == 5 and parts[3] == "tasks" and parts[4].isdigit():
                        c = store.toggle_case_task(
                            case_id,
                            int(parts[4]),
                            bool(body.get("completed", False)),
                            owner=body.get("owner"),
                        )
                        self._send_json({"ok": bool(c), "case": c})
                        return
                    if len(parts) == 3:
                        updated_case = store.update_case(
                            case_id,
                            title=body.get("title"),
                            status=body.get("status"),
                            severity=body.get("severity"),
                            notes=body.get("notes"),
                            lead_analyst=body.get("lead_analyst"),
                            initial_access_vector=body.get("initial_access_vector"),
                            patient_zero_at=body.get("patient_zero_at"),
                            detected_at=body.get("detected_at"),
                            contained_at=body.get("contained_at"),
                            closed_at=body.get("closed_at"),
                            root_cause=body.get("root_cause"),
                            control_gaps=body.get("control_gaps"),
                            lessons_learned=body.get("lessons_learned"),
                        )
                        if not updated_case:
                            self._send_json({"error": "Case not found"}, status=404)
                            return
                        self._send_json({"ok": True, "case": updated_case, "cases": store.list_cases()})
                        return
                    self._send_json({"error": "Unknown case sub-route"}, status=404)
                    return

                if self.path == "/api/calibration/apply":
                    from ..eval import apply_calibration_weights, compute_calibration_suggestions

                    overrides = body.get("overrides")
                    if not isinstance(overrides, dict):
                        cal = compute_calibration_suggestions(store.path)
                        overrides = {s["source"]: s["suggested_reliability"] for s in cal["suggestions"] if s["actionable"]}
                    saved = apply_calibration_weights(overrides)
                    self._send_json({"ok": True, "saved": saved, "calibration": compute_calibration_suggestions(store.path)})
                    return

                if self.path == "/api/calibration/reset":
                    from ..eval import compute_calibration_suggestions, reset_calibration_weights

                    reset_calibration_weights()
                    self._send_json({"ok": True, "calibration": compute_calibration_suggestions(store.path)})
                    return

                if self.path == "/api/integrations/wazuh":
                    import hmac
                    from ..wazuh import ingest_wazuh_alert

                    expected_tok = os.environ.get("TRIAGETOOL_WAZUH_TOKEN", "").strip()
                    if expected_tok:
                        hdr_tok = (self.headers.get("X-TriageTool-Token") or "").strip()
                        if not hdr_tok:
                            auth_h = (self.headers.get("Authorization") or "").strip()
                            if auth_h.lower().startswith("bearer "):
                                hdr_tok = auth_h[7:].strip()
                        if not hdr_tok or not hmac.compare_digest(hdr_tok, expected_tok):
                            self._send_json({"error": "Invalid or missing Wazuh webhook token"}, status=401)
                            return

                    alert_obj = body.get("alert") if isinstance(body.get("alert"), dict) else body
                    raw_case_id = body.get("case_id")
                    target_case = int(raw_case_id) if str(raw_case_id or "").isdigit() else None
                    auto_case = bool(body.get("auto_case", True))
                    out = ingest_wazuh_alert(alert_obj, cfg, store, case_id=target_case, auto_case=auto_case)
                    self._send_json(out)
                    return

                if self.path == "/api/misp/push":
                    rd = body.get("result")
                    if not isinstance(rd, dict):
                        self._send_json({"error": "Missing result object"}, status=400)
                        return
                    effective_client = client_profile
                    if not effective_client:
                        cname_meta = str((rd.get("metadata") or {}).get("client_name") or "").strip()
                        if cname_meta:
                            effective_client = store.get_client_by_name(cname_meta)
                    if effective_client and effective_client.get("strict_offline"):
                        self._send_json({"error": f"MISP push blocked by strict-offline policy for client '{effective_client.get('name')}'."}, status=403)
                        return
                    out = push_to_misp_event(rd, cfg)
                    self._send_json(out)
                    return

                if self.path == "/api/clients":
                    name = str(body.get("name", "")).strip()
                    if not name:
                        self._send_json({"error": "Client name is required"}, status=400)
                        return
                    split = lambda v: [x.strip() for x in (v if isinstance(v, list) else str(v or "").replace("\n", ",").split(",")) if x.strip()]
                    prof = store.upsert_client(
                        name,
                        domains=split(body.get("domains")),
                        vip_names=split(body.get("vip_names")),
                        allowlist=split(body.get("allowlist")),
                        strict_offline=bool(body.get("strict_offline", False)),
                    )
                    self._send_json({"ok": True, "client": prof, "clients": store.list_clients()})
                    return

                if self.path == "/api/feedback":
                    aid = str(body.get("artifact_id", "")).strip()
                    label = str(body.get("label", "")).strip()
                    note = str(body.get("note", "")).strip()
                    hid = body.get("history_id")
                    if not aid or not label:
                        self._send_json({"error": "artifact_id and label are required"}, status=400)
                        return
                    fid = store.add_feedback(aid, label, note=note, history_id=int(hid) if hid else None)
                    self._send_json({"ok": True, "feedback_id": fid})
                    return

                if self.path == "/api/settings":
                    updates = {}
                    for key in ("vt_api_key", "abusech_auth_key", "abuseipdb_api_key", "otx_api_key", "urlscan_api_key", "hybrid_analysis_api_key", "triage_api_key", "misp_url", "misp_api_key", "webhook_url", "llm_provider", "llm_api_key", "llm_base_url", "llm_model", "qemu_windows_image", "qemu_linux_image", "qemu_memory_mb", "qemu_timeout"):
                        if key in body and body[key] is not None:
                            updates[key] = str(body[key]).strip()
                    saved = save_user_config(updates)
                    with cfg_lock:
                        for attr in ("vt_api_key", "abusech_auth_key", "abuseipdb_api_key", "otx_api_key", "urlscan_api_key", "hybrid_analysis_api_key", "triage_api_key", "misp_url", "misp_api_key", "webhook_url", "llm_api_key", "qemu_windows_image", "qemu_linux_image"):
                            if attr in updates:
                                setattr(base_cfg, attr, saved.get(attr))
                        for attr in ("llm_provider", "llm_base_url", "llm_model"):
                            if attr in updates and saved.get(attr):
                                setattr(base_cfg, attr, saved[attr])
                        snap = replace(base_cfg)
                    self._send_json({
                        "ok": True,
                        "config_path": str(USER_CONFIG_PATH),
                        "integrations": {
                            "virustotal": bool(snap.vt_api_key),
                            "abuseipdb": bool(snap.abuseipdb_api_key),
                            "abusech_key": bool(snap.abusech_auth_key),
                            "otx": bool(snap.otx_api_key),
                            "urlscan": bool(snap.urlscan_api_key),
                            "hybrid_analysis": bool(snap.hybrid_analysis_api_key),
                            "hatching_triage": bool(snap.triage_api_key),
                            "misp": bool(snap.misp_url and snap.misp_api_key),
                            "misp_url": snap.misp_url or "",
                            "webhook": bool(snap.webhook_url),
                            "llm_api_key": bool(snap.llm_api_key),
                            "llm_provider": snap.llm_provider,
                            "llm_base_url": snap.llm_base_url,
                            "llm_model": snap.llm_model,
                            "qemu_windows_image": snap.qemu_windows_image or "",
                            "qemu_linux_image": snap.qemu_linux_image or "",
                        },
                    })
                    return

                if self.path == "/api/sandbox/provision":
                    from ..sandbox import provision_sandbox_image

                    kind = str(body.get("kind", "")).strip().lower()
                    if kind not in {"linux", "wine", "pcap"}:
                        self._send_json({"error": "kind must be 'linux', 'wine', or 'pcap'"}, status=400)
                        return

                    def run_build(set_stage):
                        set_stage(f"Building hardened '{kind}' sandbox image (one-time setup, may take 1–3 min)…")
                        return provision_sandbox_image(kind)

                    jid = jobs.submit(f"sandbox-build:{kind}", run_build)
                    self._send_json({"job_id": jid}, status=202)
                    return

                if self.path == "/api/detonate/fetch":
                    from ..sandbox import (
                        apply_sandbox_to_result_dict,
                        fetch_hatching_triage_report,
                        fetch_hybrid_analysis_report,
                    )

                    engine = str(body.get("engine", "")).strip().lower()
                    job_id = str(body.get("job_id", "")).strip()
                    sample_id = str(body.get("sample_id", "")).strip()
                    sha256 = str(body.get("sha256", "")).strip()
                    if engine == "hybrid_analysis" and job_id:
                        sb_report = fetch_hybrid_analysis_report(job_id, cfg, sha256=sha256)
                    elif engine == "hatching_triage" and sample_id:
                        sb_report = fetch_hatching_triage_report(sample_id, cfg)
                    else:
                        self._send_json({"error": "Missing engine or job_id/sample_id"}, status=400)
                        return

                    base_result = body.get("result")
                    if isinstance(base_result, dict):
                        updated = apply_sandbox_to_result_dict(base_result, sb_report, scoring_mode=cfg.scoring_mode)
                        cid = int(client_profile["id"]) if client_profile and client_profile.get("id") else None
                        cname = str(client_profile.get("name", "")) if client_profile else ""
                        raw_hid = body.get("history_id")
                        hid = int(raw_hid) if str(raw_hid or "").isdigit() else None
                        if sb_report.get("ready"):
                            if hid and store.update_scan(hid, updated, mode=f"detonate:{engine}", scoring_mode=cfg.scoring_mode):
                                pass
                            else:
                                hid = store.record_scan(updated, mode=f"detonate:{engine}", scoring_mode=cfg.scoring_mode, client_id=cid, client_name=cname)
                        payload = _rehydrate_report_dict(updated, store, hid, cid)
                        payload["sandbox_report"] = sb_report
                        self._send_json(payload)
                        return
                    self._send_json({"ok": True, "sandbox_report": sb_report})
                    return

                if self.path == "/api/detonate":
                    from ..sandbox import (
                        SandboxProvisionRequired,
                        apply_sandbox_to_result_dict,
                        detonate_auto,
                    )

                    engine = str(body.get("engine", "auto")).strip().lower()
                    filename = Path(str(body.get("filename", "sample.bin")).strip() or "sample.bin").name
                    b64 = str(body.get("content_base64", ""))
                    raw_text = body.get("text")
                    if b64:
                        data = base64.b64decode(b64)
                    elif isinstance(raw_text, str) and raw_text:
                        data = raw_text.encode("utf-8", errors="replace")
                    else:
                        self._send_json({"error": "No file or script content available to detonate"}, status=400)
                        return

                    if engine in {"hybrid_analysis", "hatching_triage"} and client_profile and client_profile.get("strict_offline"):
                        self._send_json({"error": f"Cloud sandbox blocked by strict-offline policy for client '{client_profile.get('name')}'."}, status=403)
                        return

                    def _execute_detonation(set_stage=None):
                        if set_stage:
                            set_stage(f"Running {engine} detonation for {filename}…")
                        sb_report = detonate_auto(
                            data,
                            filename,
                            cfg,
                            engine=engine,
                            auto_provision=bool(body.get("auto_provision", False)),
                            capture_pcap=bool(body.get("capture_pcap", False)),
                        )
                        base_result = body.get("result")
                        if isinstance(base_result, dict):
                            if set_stage:
                                set_stage("Re-scoring artifact with sandbox telemetry…")
                            updated = apply_sandbox_to_result_dict(base_result, sb_report, scoring_mode=cfg.scoring_mode)
                            cid = int(client_profile["id"]) if client_profile and client_profile.get("id") else None
                            cname = str(client_profile.get("name", "")) if client_profile else ""
                            raw_hid = body.get("history_id")
                            hid = int(raw_hid) if str(raw_hid or "").isdigit() else None
                            det_mode = f"detonate:{sb_report.get('engine', engine)}"
                            if not (hid and store.update_scan(hid, updated, mode=det_mode, scoring_mode=cfg.scoring_mode)):
                                hid = store.record_scan(updated, mode=det_mode, scoring_mode=cfg.scoring_mode, client_id=cid, client_name=cname)
                            payload = _rehydrate_report_dict(updated, store, hid, cid)
                            payload["sandbox_report"] = sb_report
                            return payload
                        return {"ok": True, "sandbox_report": sb_report}

                    if body.get("async"):
                        def _job_fn(set_stage):
                            try:
                                return _execute_detonation(set_stage)
                            except SandboxProvisionRequired as exc:
                                return {
                                    "needs_provision": True,
                                    "image_kind": exc.kind,
                                    "image": exc.image,
                                    "error": str(exc),
                                }

                        jid = jobs.submit(f"detonate:{filename}", _job_fn)
                        self._send_json({"job_id": jid}, status=202)
                        return

                    try:
                        out = _execute_detonation()
                    except SandboxProvisionRequired as exc:
                        self._send_json({
                            "needs_provision": True,
                            "image_kind": exc.kind,
                            "image": exc.image,
                            "error": str(exc),
                        }, status=428)
                        return

                    self._send_json(out)
                    return

                if self.path == "/api/test-ai":
                    from ..analyzers.llm_semantic import test_llm_connection

                    test_cfg = replace(
                        base_cfg,
                        llm_provider=str(body.get("llm_provider") or base_cfg.llm_provider),
                        llm_base_url=str(body.get("llm_base_url") or base_cfg.llm_base_url),
                        llm_model=str(body.get("llm_model") or base_cfg.llm_model),
                        llm_api_key=str(body.get("llm_api_key") or "").strip() or base_cfg.llm_api_key,
                    )
                    res = test_llm_connection(test_cfg)
                    self._send_json(res, status=200 if res.get("ok") else 400)
                    return

                if self.path == "/api/jobs":
                    kind = str(body.get("kind", "indicator"))
                    raw_hid = body.get("history_id")
                    existing_hid = int(raw_hid) if str(raw_hid or "").isdigit() else None
                    if kind == "file":
                        filename = Path(str(body.get("filename", "upload.bin")).strip() or "upload.bin").name
                        data = base64.b64decode(str(body.get("content_base64", "")))
                        if len(data) > MAX_UPLOAD_BYTES:
                            self._send_json({"error": "File exceeds 50 MB limit"}, status=413)
                            return
                        def run_file(set_stage):
                            set_stage("Hashing, unpacking & running analyzers…")
                            res = triage_bytes(data, filename=filename, cfg=cfg)
                            set_stage("Correlating IOCs & saving history…")
                            return _enrich_payload(res, store, cfg, history_id=existing_hid)
                        jid = jobs.submit(filename, run_file)
                    elif kind == "text":
                        filename = Path(str(body.get("filename", "pasted.txt")).strip() or "pasted.txt").name
                        raw_text = str(body.get("text", "")).encode("utf-8", errors="replace")
                        def run_text(set_stage):
                            set_stage("Analyzing pasted content…")
                            res = triage_bytes(raw_text, filename=filename, cfg=cfg)
                            set_stage("Correlating IOCs & saving history…")
                            return _enrich_payload(res, store, cfg, history_id=existing_hid)
                        jid = jobs.submit(filename, run_text)
                    else:
                        indicator = str(body.get("indicator", "")).strip()
                        if not indicator:
                            self._send_json({"error": "Indicator cannot be empty"}, status=400)
                            return
                        def run_ind(set_stage):
                            set_stage("Querying threat-intel & heuristics…")
                            res = triage_indicator(indicator, cfg)
                            set_stage("Correlating IOCs & saving history…")
                            return _enrich_payload(res, store, cfg, history_id=existing_hid)
                        jid = jobs.submit(indicator[:60], run_ind)
                    self._send_json({"job_id": jid, "status": "running"}, status=202)
                    return

                self._send_json({"error": "Not found"}, status=404)
            except (BrokenPipeError, ConnectionResetError):
                return
            except Exception as exc:
                self._send_json({"error": str(exc)}, status=500)

    return TriageHandler


def serve_gui(
    host: str = "127.0.0.1",
    port: int = 8765,
    default_cfg: Optional[RuntimeConfig] = None,
    open_browser: bool = True,
) -> None:
    cfg = default_cfg or RuntimeConfig()
    server = ThreadingHTTPServer((host, port), _make_handler(cfg))
    url = f"http://{host}:{port}"
    print(f"triagetool GUI running at {url}  (Press Ctrl+C to stop)", flush=True)

    def _handle_sigterm(_signum, _frame) -> None:
        print("\nReceived SIGTERM, stopping triagetool GUI...", flush=True)
        threading.Thread(target=server.shutdown, daemon=True).start()

    try:
        signal.signal(signal.SIGTERM, _handle_sigterm)
    except (ValueError, OSError):
        # Not main thread or platform without SIGTERM
        pass

    if open_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping triagetool GUI...", flush=True)
    finally:
        server.server_close()
