"""Unit tests for the zero-egress FakeNet/INetSim simulator and sandbox telemetry integration."""

import json
import tempfile
import unittest
from pathlib import Path

from triagetool.sandbox import (
    apply_sandbox_to_result_dict,
    parse_fakenet_log,
    signals_from_sandbox,
)
from triagetool.sandboxes import sinkhole


class TestFakeNetSimulator(unittest.TestCase):
    def test_dns_reply_supports_multiple_record_types(self):
        # Build minimal DNS query for "c2.example.invalid" with QTYPE A (1) and TXT (16)
        qname = b"\x02c2\x07example\x07invalid\x00"
        hdr = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        resp_a, name_a, qt_a = sinkhole._parse_and_reply_dns(hdr + qname + b"\x00\x01\x00\x01")
        self.assertEqual(name_a, "c2.example.invalid")
        self.assertEqual(qt_a, "A")
        self.assertIn(sinkhole.FAKE_IPV4_BYTES, resp_a)

        resp_txt, name_txt, qt_txt = sinkhole._parse_and_reply_dns(hdr + qname + b"\x00\x10\x00\x01")
        self.assertEqual(name_txt, "c2.example.invalid")
        self.assertEqual(qt_txt, "TXT")
        self.assertIn(b"v=spf1", resp_txt)

    def test_http_responder_connectivity_checks_and_dummy_payloads(self):
        st, _, body = sinkhole._build_http_response("/connecttest.txt", "www.msftconnecttest.com")
        self.assertEqual(st, 200)
        self.assertEqual(body, b"Microsoft Connect Test")

        st2, ctype2, body2 = sinkhole._build_http_response("/drop/stage.exe", "evil.invalid")
        self.assertEqual(st2, 200)
        self.assertEqual(ctype2, "application/octet-stream")
        self.assertTrue(body2.startswith(b"MZ"))

        st3, _, _ = sinkhole._build_http_response("/generate_204", "connectivitycheck.gstatic.com")
        self.assertEqual(st3, 204)

    def test_parse_fakenet_log_and_signal_injection(self):
        events = [
            {"proto": "meta", "transparent_redirect": True, "tls_ready": True, "fake_ip": "198.51.100.10"},
            {"proto": "dns", "qname": "c2.bad-domain.invalid", "qtype": "A"},
            {
                "proto": "https",
                "orig_dst": "198.51.100.10:443",
                "method": "POST",
                "host": "c2.bad-domain.invalid",
                "uri": "/gate.php",
                "user_agent": "BotAgent/1.0",
                "body_preview": "id=host01&os=linux",
                "status": 200,
            },
            {
                "proto": "tcp_raw",
                "orig_dst": "203.0.113.77:4444",
                "bytes": 16,
                "payload_ascii": "BEACON_HELLO_01",
            },
        ]
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "fakenet.jsonl"
            log.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
            parsed = parse_fakenet_log(log)

        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertTrue(parsed["transparent_redirect"])
        self.assertTrue(parsed["tls_ready"])
        self.assertEqual(parsed["total_events"], 3)
        self.assertIn("c2.bad-domain.invalid", parsed["contacted_domains"])
        self.assertIn("203.0.113.77", parsed["contacted_ips"])
        self.assertNotIn("198.51.100.10", parsed["contacted_ips"])

        report = {
            "engine": "sandbox_docker",
            "verdict": "suspicious",
            "exit_code": 0,
            "fakenet": parsed,
            "domains": parsed["contacted_domains"],
            "hosts": parsed["contacted_ips"],
        }
        sigs = signals_from_sandbox(report, "sha256:" + "a" * 64, "binary")
        titles = [s.title for s in sigs]
        self.assertTrue(any("HTTP/HTTPS" in t and "POST/Exfil" in t for t in titles))
        self.assertTrue(any("Resolved 1 Domain" in t for t in titles))
        self.assertTrue(any("Raw C2" in t for t in titles))

        base_res = {
            "artifact_id": "sha256:" + "a" * 64,
            "artifact_type": "binary",
            "display_name": "bot.elf",
            "risk_score": 0.0,
            "own_risk_score": 0.0,
            "confidence": 0.5,
            "signals": [],
            "analyzers_attempted": [],
            "analyzers_succeeded": [],
            "metadata": {"iocs": {}},
        }
        updated = apply_sandbox_to_result_dict(base_res, report)
        iocs = updated["metadata"]["iocs"]
        self.assertIn("c2.bad-domain.invalid", iocs.get("domains", []))
        self.assertIn("203.0.113.77", iocs.get("ips", []))
        self.assertIn("https://c2.bad-domain.invalid/gate.php", iocs.get("urls", []))


if __name__ == "__main__":
    unittest.main()
