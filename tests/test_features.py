"""Unit tests for enrichment, reports, correlation, jobs, webhooks, and new TI connectors."""

import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from triagetool.config import RuntimeConfig
from triagetool.enrichment import (
    collect_iocs,
    defang,
    format_iocs_csv,
    format_iocs_defanged_text,
    format_iocs_stix,
    map_mitre_techniques,
)
from triagetool.jobs import JobManager
from triagetool.pipeline import triage_bytes
from triagetool.reporters import to_html
from triagetool.storage import HistoryStore
from triagetool.webhooks import send_webhook_alert


class TestExpandedFeatures(unittest.TestCase):
    def test_noisy_or_is_now_default(self):
        cfg = RuntimeConfig()
        self.assertEqual(cfg.scoring_mode, "noisy_or")

    def test_defang_and_ioc_exports(self):
        self.assertEqual(defang("https://evil.example.tk/login"), "hxxps[:]//evil[.]example[.]tk/login")
        sample = {
            "artifact_id": "sha256:" + "a" * 64,
            "artifact_type": "email",
            "display_name": "phish.eml",
            "metadata": {
                "sha256": "a" * 64,
                "from": "bad@evil.tk",
                "extracted_urls": ["https://evil.example.tk/auth"],
                "iocs": {"ips": ["198.51.100.5"], "domains": ["evil.example.tk"]},
            },
            "children": [],
        }
        iocs = collect_iocs(sample)
        self.assertIn("a" * 64, iocs["sha256"])
        self.assertIn("https://evil.example.tk/auth", iocs["urls"])
        self.assertIn("198.51.100.5", iocs["ips"])
        self.assertIn("hxxps[:]//evil[.]example[.]tk/auth", format_iocs_defanged_text(iocs))
        self.assertIn("type,value,defanged", format_iocs_csv(iocs))
        stix = json.loads(format_iocs_stix(iocs, name="test"))
        self.assertEqual(stix["type"], "bundle")
        self.assertTrue(len(stix["objects"]) >= 3)

    def test_mitre_mapping_and_html_report(self):
        js = b"var s = new ActiveXObject('WScript.Shell'); s.Run('powershell -enc AAAA');"
        res = triage_bytes(js, filename="dropper.pdf.js", cfg=RuntimeConfig(online=False))
        mitre = map_mitre_techniques(res.to_dict())
        ids = {t["id"] for t in mitre}
        self.assertIn("T1059.001", ids)
        self.assertIn("T1036.007", ids)

        html = to_html(res)
        self.assertIn("<!doctype html>", html)
        self.assertIn("MITRE ATT&amp;CK", html)
        self.assertIn("dropper.pdf.js", html)

    def test_cross_scan_correlation(self):
        with tempfile.TemporaryDirectory() as td:
            st = HistoryStore(Path(td) / "corr.db")
            r1 = {
                "artifact_id": "sha256:111",
                "display_name": "first.eml",
                "artifact_type": "email",
                "risk_score": 8.5,
                "confidence": 0.85,
                "verdict": "HIGH_RISK",
                "metadata": {"extracted_urls": ["https://shared-c2.example.tk/x"]},
                "children": [],
            }
            r2 = {
                "artifact_id": "sha256:222",
                "display_name": "second.eml",
                "artifact_type": "email",
                "risk_score": 7.9,
                "confidence": 0.80,
                "verdict": "HIGH_RISK",
                "metadata": {"extracted_urls": ["https://shared-c2.example.tk/x"]},
                "children": [],
            }
            hid1 = st.record_scan(r1)
            hid2 = st.record_scan(r2)
            corrs = st.find_correlations(r2, exclude_history_id=hid2)
            self.assertEqual(len(corrs), 1)
            self.assertEqual(corrs[0]["history_id"], hid1)
            self.assertIn("https://shared-c2.example.tk/x", corrs[0]["shared_indicators"])

    def test_job_manager_lifecycle(self):
        jm = JobManager()
        jid = jm.submit("demo", lambda set_stage: (set_stage("Working"), {"ok": True})[1])
        deadline = time.time() + 2.0
        job = jm.get(jid)
        while job and job["status"] == "running" and time.time() < deadline:
            time.sleep(0.02)
            job = jm.get(jid)
        self.assertIsNotNone(job)
        self.assertEqual(job["status"], "done")
        self.assertEqual(job["result"], {"ok": True})

    def test_webhook_skips_low_risk_and_posts_high_risk(self):
        self.assertFalse(send_webhook_alert("https://hooks.example.com/x", {"risk_score": 3.0}))
        with patch("urllib.request.urlopen") as mock_open:
            mock_open.return_value.__enter__.return_value.status = 200
            ok = send_webhook_alert("https://hooks.example.com/x", {"risk_score": 8.5, "verdict": "HIGH_RISK", "display_name": "bad.exe"})
            self.assertTrue(ok)
            self.assertTrue(mock_open.called)

    def test_threatfox_otx_urlscan_mocked(self):
        from triagetool.analyzers.threat_intel import LookupCache, _lookup_otx, _lookup_threatfox, _lookup_urlscan
        from triagetool.models.signals import ArtifactBundle

        with tempfile.TemporaryDirectory() as td:
            cache = LookupCache(Path(td) / "c.db")
            cfg = RuntimeConfig(otx_api_key="otx-k", urlscan_api_key="us-k")
            b = ArtifactBundle(artifact_id="domain:evil.tk", artifact_type="domain", display_name="evil.tk")

            with patch(
                "triagetool.analyzers.threat_intel._http_json",
                return_value={"query_status": "ok", "data": [{"malware_printable": "AgentTesla", "confidence_level": 90, "threat_type": "payload_delivery"}]},
            ):
                _lookup_threatfox(b, "evil.tk", cfg, cache)
            with patch("triagetool.analyzers.threat_intel._http_json", return_value={"pulse_info": {"count": 4}}):
                _lookup_otx(b, "domain/evil.tk/general", "otx:evil.tk", cfg, cache)
            with patch(
                "triagetool.analyzers.threat_intel._http_json",
                return_value={"results": [{"verdicts": {"overall": {"malicious": True}}}]},
            ):
                _lookup_urlscan(b, "evil.tk", cfg, cache)

            srcs = {s.source for s in b.signals}
            self.assertTrue({"threatfox", "otx", "urlscan"}.issubset(srcs))

    def test_client_workspace_vip_bec_strict_offline_and_cross_client(self):
        from email.message import EmailMessage

        with tempfile.TemporaryDirectory() as td:
            st = HistoryStore(Path(td) / "mssp.db")
            acme = st.upsert_client("Acme Corp", domains=["acme.com"], vip_names=["Jane Doe"], strict_offline=True)
            globex = st.upsert_client("Globex", domains=["globex.io"], vip_names=["Bob Lee"], strict_offline=False)
            self.assertIsNotNone(acme)
            self.assertIsNotNone(globex)
            self.assertEqual(len(st.list_clients()), 2)

            # VIP impersonation from outside acme.com + strict offline enforced
            msg = EmailMessage()
            msg["From"] = "Jane Doe <jane.doe@evil.tk>"
            msg["Subject"] = "Quick question"
            msg["Authentication-Results"] = "mx.acme.com; spf=pass; dkim=pass; dmarc=pass"
            msg.set_content("Can you review https://shared-phish.example.tk/doc ?")
            res = triage_bytes(msg.as_bytes(), "vip.eml", RuntimeConfig(online=True, client_profile=acme))
            self.assertTrue(any(s.source == "client_vip_check" for s in res.signals))
            self.assertIn("Strict offline", res.metadata.get("offline_warning", ""))

            # Record under Acme, then scan matching indicator under Globex -> cross_client=True
            hid_a = st.record_scan(res.to_dict(), client_id=acme["id"], client_name=acme["name"])
            globex_scan = {
                "artifact_id": "url:https://shared-phish.example.tk/doc",
                "display_name": "https://shared-phish.example.tk/doc",
                "artifact_type": "url",
                "risk_score": 8.2,
                "confidence": 0.80,
                "verdict": "HIGH_RISK",
                "metadata": {},
                "children": [],
            }
            hid_g = st.record_scan(globex_scan, client_id=globex["id"], client_name=globex["name"])
            corrs = st.find_correlations(globex_scan, exclude_history_id=hid_g, current_client_id=globex["id"])
            self.assertTrue(any(c["history_id"] == hid_a and c["cross_client"] and c["client_name"] == "Acme Corp" for c in corrs))
            self.assertTrue(st.delete_client(globex["id"]))

    def test_ssrf_guard_blocks_private_and_loopback(self):
        from triagetool.analyzers.network import _is_blocked_host

        self.assertTrue(_is_blocked_host("127.0.0.1"))
        self.assertTrue(_is_blocked_host("localhost"))
        self.assertTrue(_is_blocked_host("192.168.1.10"))
        self.assertTrue(_is_blocked_host("169.254.169.254"))
        self.assertFalse(_is_blocked_host("1.1.1.1"))

    def test_indexed_correlation_ignores_noise_domains_and_filters_history(self):
        with tempfile.TemporaryDirectory() as td:
            st = HistoryStore(Path(td) / "idx.db")
            r1 = {"artifact_id": "sha256:1", "display_name": "a.docx", "artifact_type": "document", "risk_score": 2.5, "confidence": 0.7, "verdict": "LOW_RISK", "metadata": {"iocs": {"domains": ["w3.org", "schemas.openxmlformats.org"]}}, "children": []}
            r2 = {"artifact_id": "sha256:2", "display_name": "b.docx", "artifact_type": "document", "risk_score": 2.5, "confidence": 0.7, "verdict": "LOW_RISK", "metadata": {"iocs": {"domains": ["w3.org", "schemas.openxmlformats.org"]}}, "children": []}
            st.record_scan(r1)
            h2 = st.record_scan(r2)
            # Noise domains must NOT trigger false correlation
            self.assertEqual(st.find_correlations(r2, exclude_history_id=h2), [])
            # History search & verdict filter
            self.assertEqual(len(st.list_history(query="b.docx")), 1)
            self.assertEqual(len(st.list_history(verdict="MALICIOUS")), 0)

    def test_dkim_unaligned_and_arc_headers(self):
        from email.message import EmailMessage

        msg = EmailMessage()
        msg["From"] = "billing@victim-bank.com"
        msg["Subject"] = "Notice"
        msg["ARC-Authentication-Results"] = "i=1; mx.google.com; dkim=pass header.d=unrelated-relay.net; spf=pass"
        msg.set_content("Hello customer.")
        res = triage_bytes(msg.as_bytes(), "arc.eml", RuntimeConfig(online=False))
        self.assertTrue(any("Unaligned DKIM Signing Domain" in s.title for s in res.signals))

    def test_misp_lookup_and_push_mocked(self):
        from triagetool.misp import lookup_misp, push_to_misp_event
        from triagetool.models.signals import ArtifactBundle

        cfg = RuntimeConfig(misp_url="https://misp.local", misp_api_key="misp-key")
        b = ArtifactBundle(artifact_id="domain:evil.tk", artifact_type="domain", display_name="evil.tk")
        with patch("triagetool.misp._misp_request", return_value={"response": {"Attribute": [{"event_id": "42"}]}}):
            lookup_misp(b, "evil.tk", cfg)
        self.assertTrue(any(s.source == "misp" for s in b.signals))

        with patch("triagetool.misp._misp_request", return_value={"Event": {"id": "99"}}):
            out = push_to_misp_event({"display_name": "evil.tk", "verdict": "HIGH_RISK", "risk_score": 8.2, "artifact_type": "domain", "metadata": {"hostname": "evil.tk"}, "signals": [], "children": []}, cfg)
        self.assertTrue(out["ok"] and out["event_id"] == "99")

    def test_feedback_calibration_and_client_summary(self):
        from triagetool.eval import evaluate_from_feedback
        from triagetool.reporters import to_client_summary_html

        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "fb.db"
            st = HistoryStore(db)
            h1 = st.record_scan({"artifact_id": "sha256:x", "display_name": "bad.js", "artifact_type": "script", "risk_score": 8.8, "confidence": 0.85, "verdict": "HIGH_RISK"})
            st.add_feedback("sha256:x", "true_positive", history_id=h1)
            fb = evaluate_from_feedback(db)
            self.assertEqual(fb["true_positives"], 1)
            self.assertEqual(fb["precision"], 1.0)

            html = to_client_summary_html("Acme Corp", st.list_history())
            self.assertIn("Acme Corp", html)
            self.assertIn("bad.js", html)

    def test_response_kit_generates_playbook_kql_splunk_m365_yara_and_sigma(self):
        from triagetool.response_kit import build_response_kit

        sample = {
            "artifact_id": "sha256:" + "a" * 64,
            "artifact_type": "binary",
            "display_name": "dropper.exe",
            "risk_score": 9.1,
            "confidence": 0.88,
            "verdict": "MALICIOUS",
            "recommended_action": "BLOCK_AND_ESCALATE",
            "signals": [
                {
                    "signal_id": "s1",
                    "category": "behavioral",
                    "source": "sandbox_wine",
                    "title": "Sandbox: Registry Persistence Access (1)",
                    "description": "CurrentVersion\\Run",
                    "severity": 0.8,
                    "weight": 0.9,
                    "reliability": 0.9,
                    "direction": "malicious",
                    "evidence_ref": "sandbox:registry",
                }
            ],
            "metadata": {
                "sha256": "a" * 64,
                "size_bytes": 16384,
                "detected_format": "pe",
                "client_name": "Acme Corp",
                "binary_profile": {"imphash": "deadbeef12345678", "capabilities": {"Execution": ["CreateProcessA"]}},
                "sandbox_report": {
                    "engine": "sandbox_wine",
                    "registry_keys": ["CurrentVersion\\Run\\Updater"],
                    "suspicious_indicators": ["powershell.exe"],
                    "hosts": ["198.51.100.42"],
                    "domains": ["c2.example.invalid"],
                },
            },
            "children": [],
        }
        kit = build_response_kit(sample)
        self.assertTrue(len(kit["checklist"]) >= 3)
        self.assertIn("Acme Corp", kit["client_email"])
        self.assertIn("DeviceFileEvents", kit["kql"])
        self.assertIn("DeviceRegistryEvents", kit["kql"])
        self.assertIn("index=*", kit["splunk"])
        self.assertIn('import "pe"', kit["yara"])
        self.assertIn("uint16(0) == 0x5A4D", kit["yara"])
        self.assertIn("pe.imphash()", kit["yara"])
        self.assertIn("logsource:", kit["sigma"])
        self.assertIn("selection_registry:", kit["sigma"])
        self.assertIn("198.51.100.42", kit["blocklist"])

        email_sample = {
            "artifact_id": "sha256:" + "b" * 64,
            "artifact_type": "email",
            "display_name": "urgent.eml",
            "risk_score": 8.4,
            "confidence": 0.8,
            "verdict": "HIGH_RISK",
            "recommended_action": "QUARANTINE_AND_REVIEW",
            "signals": [],
            "metadata": {
                "subject": "Urgent Invoice",
                "from": "spoof@evil.invalid",
                "iocs": {"senders": ["spoof@evil.invalid"], "urls": ["https://evil.invalid/login"]},
            },
            "children": [],
        }
        ekit = build_response_kit(email_sample)
        self.assertIn("New-ComplianceSearch", ekit["m365_purge"])
        self.assertIn("EmailEvents", ekit["kql"])

    def test_incident_cases_and_case_brief_html(self):
        from triagetool.reporters import to_case_brief_html
        from triagetool.storage import HistoryStore

        with tempfile.TemporaryDirectory() as td:
            st = HistoryStore(Path(td) / "cases.db")
            h1 = st.record_scan({
                "artifact_id": "sha256:" + "1" * 64,
                "display_name": "phish.eml",
                "artifact_type": "email",
                "risk_score": 8.5,
                "confidence": 0.85,
                "verdict": "HIGH_RISK",
                "metadata": {"sha256": "1" * 64, "iocs": {"domains": ["evil.invalid"]}},
            })
            h2 = st.record_scan({
                "artifact_id": "sha256:" + "2" * 64,
                "display_name": "dropper.exe",
                "artifact_type": "binary",
                "risk_score": 9.3,
                "confidence": 0.92,
                "verdict": "MALICIOUS",
                "metadata": {"sha256": "2" * 64},
            })
            c = st.create_case("Phishing Campaign #1", client_name="Acme Corp", severity="HIGH", history_ids=[h1])
            self.assertEqual(c["scan_count"], 1)
            self.assertTrue(st.add_scan_to_case(c["id"], h2))
            updated = st.update_case(c["id"], status="CONTAINED", notes="Blocked sender and isolated host.")
            self.assertEqual(updated["status"], "CONTAINED")
            self.assertEqual(updated["scan_count"], 2)

            brief = to_case_brief_html(updated)
            self.assertIn("Phishing Campaign #1", brief)
            self.assertIn("Acme Corp", brief)
            self.assertIn("phish.eml", brief)
            self.assertIn("dropper.exe", brief)
            self.assertIn("evil[.]invalid", brief)

            self.assertTrue(st.delete_case(c["id"]))
            self.assertIsNone(st.get_case(c["id"]))

    def test_self_tuning_calibration_suggestions_and_apply(self):
        from triagetool.eval import apply_calibration_weights, compute_calibration_suggestions, reset_calibration_weights
        from triagetool.storage import HistoryStore

        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "cal.db"
            wpath = Path(td) / "weights.json"
            st = HistoryStore(db)
            for i in range(3):
                h = st.record_scan({
                    "artifact_id": f"sha256:fp{i}",
                    "display_name": f"noisy{i}.eml",
                    "artifact_type": "email",
                    "risk_score": 6.5,
                    "confidence": 0.6,
                    "verdict": "SUSPICIOUS",
                    "signals": [{"source": "email_heuristic", "direction": "malicious", "severity": 0.6}],
                })
                st.add_feedback(f"sha256:fp{i}", "false_positive", history_id=h)

            cal = compute_calibration_suggestions(db)
            self.assertEqual(cal["false_positives"], 3)
            eh = next(s for s in cal["suggestions"] if s["source"] == "email_heuristic")
            self.assertTrue(eh["actionable"])
            self.assertLess(eh["suggested_reliability"], eh["current_reliability"])

            saved = apply_calibration_weights({"email_heuristic": eh["suggested_reliability"]}, path=wpath)
            self.assertIn("email_heuristic", saved["source_reliability"])
            self.assertTrue(reset_calibration_weights(path=wpath))

    def test_urlscan_exact_url_and_domain_fallback(self):
        from unittest.mock import patch
        from triagetool.analyzers.threat_intel import LookupCache, _lookup_urlscan
        from triagetool.config import RuntimeConfig
        from triagetool.models.signals import ArtifactBundle

        with tempfile.TemporaryDirectory() as td:
            cache = LookupCache(Path(td) / "us.db")
            cfg = RuntimeConfig(urlscan_api_key="us-key")
            hit = {
                "results": [
                    {
                        "task": {"uuid": "abc-123", "time": "2026-12-26T00:00:00Z"},
                        "page": {"ip": "198.51.100.42", "asnname": "TEST-ASN", "title": "Login"},
                        "verdicts": {"overall": {"malicious": True}},
                    }
                ]
            }
            # 1. Exact URL hit
            b1 = ArtifactBundle(artifact_id="url:1", artifact_type="url", display_name="https://evil.invalid/login")
            with patch("triagetool.analyzers.threat_intel._http_json", return_value=hit):
                _lookup_urlscan(b1, "evil.invalid", cfg, cache, url="https://evil.invalid/login")
            self.assertEqual(b1.metadata["intel_summary"]["urlscan"]["match_scope"], "exact_url")
            self.assertEqual(b1.metadata["intel_summary"]["urlscan"]["malicious"], 1)

            # 2. Exact URL raises 400 -> smoothly falls back to domain search
            b2 = ArtifactBundle(artifact_id="url:2", artifact_type="url", display_name="https://evil.invalid/weird[1]")
            with patch("triagetool.analyzers.threat_intel._http_json", side_effect=[RuntimeError("HTTP 400"), hit]):
                _lookup_urlscan(b2, "evil.invalid", cfg, cache, url="https://evil.invalid/weird[1]")
            self.assertEqual(b2.metadata["intel_summary"]["urlscan"]["match_scope"], "domain_fallback")
            self.assertEqual(b2.metadata["intel_summary"]["urlscan"]["total"], 1)


if __name__ == "__main__":
    unittest.main()
