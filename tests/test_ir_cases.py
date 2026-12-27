"""Unit tests for the MSSP/SOC IR Case Workspace (Blast Radius, Timeline/Metrics, Playbook & PIR)."""

import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from triagetool.evidence import build_case_evidence_zip
from triagetool.reporters import to_case_brief_html
from triagetool.storage import HistoryStore


class TestIRCaseWorkspace(unittest.TestCase):
    def test_case_blast_radius_timeline_metrics_playbook_and_exports(self):
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "ir_cases.db"
            st = HistoryStore(db)
            client = st.upsert_client("Acme Corp", domains=["acme.com"], vip_names=["Jane Doe"])
            hid = st.record_scan(
                {
                    "artifact_id": "sha256:" + "d" * 64,
                    "display_name": "urgent_wire.eml",
                    "artifact_type": "email",
                    "risk_score": 8.6,
                    "confidence": 0.9,
                    "verdict": "HIGH_RISK",
                    "metadata": {
                        "sha256": "d" * 64,
                        "email_headers": {"to": "Jane Doe <jane.doe@acme.com>"},
                        "iocs": {"ips": ["10.20.30.40", "198.51.100.42"]},
                    },
                    "signals": [],
                    "children": [],
                },
                client_id=client["id"],
                client_name="Acme Corp",
            )

            case = st.create_case(
                "Q4 BEC Wire Fraud Attempt",
                client_id=client["id"],
                client_name="Acme Corp",
                severity="HIGH",
                history_ids=[hid],
                lead_analyst="Alex (SOC L2)",
                template="phishing_bec",
            )
            cid = case["id"]
            self.assertEqual(case["lead_analyst"], "Alex (SOC L2)")
            self.assertGreaterEqual(len(case["tasks"]), 5)
            self.assertEqual(case["metrics"]["playbook_pct"], 0)
            self.assertTrue(any("Opened" in ev["title"] for ev in case["timeline"]))

            # 1-Click Auto-Detect Blast Radius from linked scans
            case, added = st.auto_detect_case_assets(cid)
            self.assertEqual(added, 2)  # jane.doe@acme.com (VIP) + 10.20.30.40 (internal host)
            assert case is not None
            mailboxes = [a for a in case["assets"] if a["asset_type"] == "mailbox"]
            self.assertEqual(len(mailboxes), 1)
            self.assertEqual(mailboxes[0]["privilege"], "vip")
            self.assertEqual(mailboxes[0]["criticality"], "high")

            # Idempotent re-run adds 0 duplicates
            _, added_again = st.auto_detect_case_assets(cid)
            self.assertEqual(added_again, 0)

            # Update asset containment -> auto-logs to timeline & updates KPI
            case = st.update_case_asset(cid, mailboxes[0]["id"], containment_status="creds_reset")
            assert case is not None
            self.assertEqual(case["metrics"]["assets_contained"], 1)
            self.assertEqual(case["metrics"]["assets_total"], 2)
            self.assertTrue(any("CREDS_RESET" in ev["title"] for ev in case["timeline"]))

            # Set Patient Zero & Detected timestamps + mark CONTAINED -> computes Dwell Time & MTTC
            case = st.update_case(
                cid,
                status="CONTAINED",
                initial_access_vector="Spearphishing email bypassing SEG",
                patient_zero_at="2026-12-26T10:00:00Z",
                detected_at="2026-12-26T12:30:00Z",
                contained_at="2026-12-26T13:15:00Z",
                root_cause="Missing DMARC reject policy allowed lookalike domain.",
                control_gaps="DMARC p=none; no conditional access token protection.",
                lessons_learned="Enforce DMARC p=reject and FIDO2 MFA for VIPs.",
            )
            assert case is not None
            self.assertEqual(case["metrics"]["dwell_label"], "2h 30m")
            self.assertEqual(case["metrics"]["mttc_label"], "45m")

            # Toggle first playbook task -> stamps completed_at & increments progress
            t0 = case["tasks"][0]
            case = st.toggle_case_task(cid, t0["id"], True)
            assert case is not None
            self.assertGreater(case["metrics"]["playbook_pct"], 0)
            self.assertTrue(case["tasks"][0]["completed_at"])

            # Verify Case Brief HTML & Evidence Bundle ZIP include all IR sections
            brief_html = to_case_brief_html(case)
            self.assertIn("2h 30m", brief_html)
            self.assertIn("45m", brief_html)
            self.assertIn("jane.doe@acme.com", brief_html)
            self.assertIn("Post-Incident Review (PIR)", brief_html)
            self.assertIn("DMARC p=reject", brief_html)

            zbytes, _ = build_case_evidence_zip(case)
            with zipfile.ZipFile(io.BytesIO(zbytes)) as zf:
                meta = json.loads(zf.read("case_metadata.json").decode("utf-8"))
                self.assertEqual(meta["metrics"]["dwell_label"], "2h 30m")
                self.assertEqual(len(meta["assets"]), 2)
                self.assertIn("Post-Incident Review", zf.read("case_brief.html").decode("utf-8"))

            # Delete case cascades cleanly
            self.assertTrue(st.delete_case(cid))
            self.assertIsNone(st.get_case(cid))


if __name__ == "__main__":
    unittest.main()
