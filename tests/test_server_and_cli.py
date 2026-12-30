"""Tests covering GUI HTTP routes, CSRF guard, CLI commands, 7z decryption, and audit fixes."""

import io
import json
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stdout
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from triagetool import cli
from triagetool.analyzers.utils import registrable_domain
from triagetool.config import RuntimeConfig
from triagetool.gui.server import _make_handler
from triagetool.models.signals import ArtifactBundle, Signal
from triagetool.pipeline import triage_bytes, triage_indicator
from triagetool.reporters import to_html
from triagetool.scoring.engine import score_bundle


class TestAuditFixesAndIntegration(unittest.TestCase):
    def test_strict_offline_blocks_cloud_llm(self):
        client = {"id": 1, "name": "SecretCo", "domains": [], "vip_names": [], "allowlist": [], "strict_offline": True}
        cfg = RuntimeConfig(online=True, use_llm=True, llm_provider="gemini", llm_api_key="AIzaTEST", client_profile=client)
        with patch("triagetool.analyzers.llm_semantic._call_provider") as mock_llm:
            res = triage_bytes(b"confidential memo", "memo.txt", cfg)
            mock_llm.assert_not_called()
            self.assertIn("Strict offline", res.metadata.get("offline_warning", ""))

        res_ind = triage_indicator("https://example.com", cfg)
        self.assertIn("Strict offline", res_ind.metadata.get("offline_warning", ""))

        with tempfile.TemporaryDirectory() as td, patch("triagetool.cli.send_webhook_alert") as mock_wh:
            wh_cfg = RuntimeConfig(online=True, webhook_url="https://hooks.slack.com/services/T/B/X", cache_path=Path(td) / "wh.db", client_profile=client)
            cli._record_and_alert(res_ind, wh_cfg)
            mock_wh.assert_not_called()

    def test_threatfox_and_misp_trigger_malicious_floor(self):
        for src in ("threatfox", "misp"):
            b = ArtifactBundle(artifact_id=f"domain:{src}.tk", artifact_type="domain")
            b.add_signal(
                Signal(
                    signal_id="s1",
                    category="reputation",
                    source=src,
                    title=f"{src} hit",
                    description="",
                    severity=0.90,
                    weight=0.95,
                    reliability=0.92,
                    direction="malicious",
                    metadata={"engine_hits": 3},
                )
            )
            res = score_bundle(b)
            self.assertGreaterEqual(res.risk_score, 9.0, f"{src} should trigger 9.0 floor")
            self.assertIn("CONFIRMED_MALICIOUS_FLOOR", res.guardrails_triggered)

    def test_registrable_domain_strips_subdomains(self):
        self.assertEqual(registrable_domain("docs.python.org"), "python.org")
        self.assertEqual(registrable_domain("login.secure.example.co.uk"), "example.co.uk")
        self.assertEqual(registrable_domain("198.51.100.1"), "198.51.100.1")

    def test_html_report_renders_nested_children(self):
        from tests.test_pipeline import _make_eml_with_zip_js

        js = b"var s = new ActiveXObject('WScript.Shell'); s.Run('powershell -enc AAAA');"
        res = triage_bytes(_make_eml_with_zip_js(js, clean_headers=True), "notes.eml", RuntimeConfig(online=False))
        html = to_html(res)
        self.assertIn("Nested Artifacts", html)
        self.assertIn("invoice.pdf.js", html)
        self.assertIn("Driven by nested artifact", html)

    @unittest.skipUnless(shutil.which("7z"), "7z binary not installed")
    def test_7z_aes256_password_and_wrong_password(self):
        with tempfile.TemporaryDirectory() as td:
            js = Path(td) / "payload.js"
            js.write_text("var s = new ActiveXObject('WScript.Shell'); s.Run('powershell -enc AAAA');")
            z = Path(td) / "locked.zip"
            subprocess.run(["7z", "a", "-mem=AES256", "-pinfected", str(z), str(js)], check=True, capture_output=True)
            raw = z.read_bytes()

            r_wrong = triage_bytes(raw, "locked.zip", RuntimeConfig(online=False, archive_password="wrong"))
            self.assertEqual(len(r_wrong.children), 0)

            r_ok = triage_bytes(raw, "locked.zip", RuntimeConfig(online=False, archive_password="infected"))
            self.assertEqual(len(r_ok.children), 1)
            self.assertEqual(r_ok.driven_by_display_name, "payload.js")

    def test_gui_server_csrf_jobs_and_history_exports(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = RuntimeConfig(online=False, cache_path=Path(td) / "srv.db")
            srv = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(cfg))
            port = srv.server_address[1]
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                # Cross-origin POST must be rejected (403)
                evil_req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/settings",
                    data=json.dumps({"webhook_url": "https://evil.example"}).encode(),
                    headers={"Content-Type": "application/json", "Origin": "https://evil.example"},
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(evil_req)
                self.assertEqual(ctx.exception.code, 403)

                # Localhost /api/jobs + /api/history/<id> re-hydration includes html & markdown
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/jobs",
                    data=json.dumps({"kind": "indicator", "indicator": "https://docs.python.org/", "online": False}).encode(),
                    headers={"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{port}"},
                )
                jid = json.loads(urllib.request.urlopen(req).read().decode())["job_id"]
                job = {}
                for _ in range(40):
                    job = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{port}/api/jobs/{jid}").read().decode())
                    if job["status"] == "done":
                        break
                    time.sleep(0.05)
                self.assertEqual(job["status"], "done")
                hid = job["result"]["history_id"]

                rehyd = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{port}/api/history/{hid}").read().decode())
                self.assertIn("<!doctype html>", rehyd["html"])
                self.assertIn("# Triage Report", rehyd["markdown"])

                # /api/cases lifecycle + IR sub-routes + evidence.zip + brief HTML + invalid/missing ID checks
                creq = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/cases",
                    data=json.dumps({"title": "HTTP Test Case", "severity": "HIGH", "history_ids": [hid]}).encode(),
                    headers={"Content-Type": "application/json"},
                )
                case_id = json.loads(urllib.request.urlopen(creq).read().decode())["case"]["id"]
                brief = urllib.request.urlopen(f"http://127.0.0.1:{port}/api/cases/{case_id}/brief").read().decode()
                self.assertIn("HTTP Test Case", brief)

                # Case IR sub-routes: assets, playbook, tasks, timeline, and evidence.zip
                areq = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/cases/{case_id}/assets",
                    data=json.dumps({"asset_type": "host", "identifier": "WKSTN-01", "criticality": "high"}).encode(),
                    headers={"Content-Type": "application/json"},
                )
                ares = json.loads(urllib.request.urlopen(areq).read().decode())
                self.assertEqual(len(ares["case"]["assets"]), 1)
                aid = ares["case"]["assets"][0]["id"]

                pbreq = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/cases/{case_id}/playbook",
                    data=json.dumps({"template": "generic"}).encode(),
                    headers={"Content-Type": "application/json"},
                )
                pbres = json.loads(urllib.request.urlopen(pbreq).read().decode())
                tid = pbres["case"]["tasks"][0]["id"]

                treq = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/cases/{case_id}/tasks/{tid}",
                    data=json.dumps({"completed": True}).encode(),
                    headers={"Content-Type": "application/json"},
                )
                tres = json.loads(urllib.request.urlopen(treq).read().decode())
                self.assertGreater(tres["case"]["metrics"]["playbook_pct"], 0)

                zcase = urllib.request.urlopen(f"http://127.0.0.1:{port}/api/cases/{case_id}/evidence.zip").read()
                self.assertTrue(zcase.startswith(b"PK"))
                zhist = urllib.request.urlopen(f"http://127.0.0.1:{port}/api/history/{hid}/evidence.zip").read()
                self.assertTrue(zhist.startswith(b"PK"))

                del_asset = urllib.request.Request(f"http://127.0.0.1:{port}/api/cases/{case_id}/assets/{aid}", method="DELETE")
                self.assertTrue(json.loads(urllib.request.urlopen(del_asset).read().decode())["ok"])

                # Nonexistent case ID must return 404 (not write orphan rows)
                miss_req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/cases/999999/assets",
                    data=json.dumps({"identifier": "ghost"}).encode(),
                    headers={"Content-Type": "application/json"},
                )
                with self.assertRaises(urllib.error.HTTPError) as miss_ctx:
                    urllib.request.urlopen(miss_req)
                self.assertEqual(miss_ctx.exception.code, 404)

                bad_req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/cases/not-an-id",
                    data=json.dumps({"status": "CLOSED"}).encode(),
                    headers={"Content-Type": "application/json"},
                )
                with self.assertRaises(urllib.error.HTTPError) as bad_ctx:
                    urllib.request.urlopen(bad_req)
                self.assertEqual(bad_ctx.exception.code, 400)
                del_req = urllib.request.Request(f"http://127.0.0.1:{port}/api/cases/{case_id}", method="DELETE")
                self.assertTrue(json.loads(urllib.request.urlopen(del_req).read().decode())["ok"])

                # Strict-offline client must block /api/misp/push (403) and outbound webhooks
                cl_req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/clients",
                    data=json.dumps({"name": "OfflineCo", "strict_offline": True}).encode(),
                    headers={"Content-Type": "application/json"},
                )
                cl_id = json.loads(urllib.request.urlopen(cl_req).read().decode())["client"]["id"]
                misp_req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/misp/push",
                    data=json.dumps({"client_id": cl_id, "result": {"display_name": "secret.pdf", "metadata": {"client_name": "OfflineCo"}}}).encode(),
                    headers={"Content-Type": "application/json"},
                )
                with self.assertRaises(urllib.error.HTTPError) as misp_ctx:
                    urllib.request.urlopen(misp_req)
                self.assertEqual(misp_ctx.exception.code, 403)

                # /api/calibration endpoint responds cleanly
                cal = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{port}/api/calibration").read().decode())
                self.assertIn("suggestions", cal)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_cli_scan_and_scan_dir(self):
        with tempfile.TemporaryDirectory() as td:
            f1 = Path(td) / "hello.py"
            f1.write_text("print('hello world')\n")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli.main(["scan-dir", td, "--offline"])
            self.assertEqual(rc, 0)
            self.assertIn("hello.py", buf.getvalue())

    def test_health_endpoint_allowed_origins_and_env_serve_defaults(self):
        import os

        with patch.dict(os.environ, {"TRIAGETOOL_HOST": "0.0.0.0", "TRIAGETOOL_PORT": "9090"}, clear=False):
            parsed = cli.build_parser().parse_args(["serve", "--no-browser"])
            self.assertEqual(parsed.host, "0.0.0.0")
            self.assertEqual(parsed.port, 9090)

        with tempfile.TemporaryDirectory() as td:
            cfg = RuntimeConfig(online=False, cache_path=Path(td) / "health.db")
            srv = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(cfg))
            port = srv.server_address[1]
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                for ep in ("/health", "/api/health"):
                    h = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{port}{ep}").read().decode())
                    self.assertEqual(h["status"], "ok")
                    self.assertIn("version", h)

                # Explicit TRIAGETOOL_ALLOWED_ORIGINS permits reverse-proxied origin while still rejecting others
                with patch.dict(os.environ, {"TRIAGETOOL_ALLOWED_ORIGINS": "https://triage.corp.local, https://soc.internal:8443"}, clear=False):
                    ok_req = urllib.request.Request(
                        f"http://127.0.0.1:{port}/api/clients",
                        data=json.dumps({"name": "ProxyClient"}).encode(),
                        headers={"Content-Type": "application/json", "Origin": "https://triage.corp.local"},
                    )
                    res = json.loads(urllib.request.urlopen(ok_req).read().decode())
                    self.assertTrue(res["ok"])

                    bad_req = urllib.request.Request(
                        f"http://127.0.0.1:{port}/api/clients",
                        data=json.dumps({"name": "EvilClient"}).encode(),
                        headers={"Content-Type": "application/json", "Origin": "https://evil.example"},
                    )
                    with self.assertRaises(urllib.error.HTTPError) as ctx:
                        urllib.request.urlopen(bad_req)
                    self.assertEqual(ctx.exception.code, 403)
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
