"""Unit tests for hardened Docker sandbox, cloud sandboxes, and rich binary/TI intel."""

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from triagetool.analyzers.binary import analyze_pe
from triagetool.analyzers.threat_intel import LookupCache, _lookup_virustotal
from triagetool.config import RuntimeConfig
from triagetool.gui.server import _make_handler
from triagetool.models.signals import ArtifactBundle
from triagetool.sandbox import (
    SandboxProvisionRequired,
    apply_sandbox_to_result_dict,
    build_docker_sandbox_cmd,
    build_qemu_sandbox_cmd,
    build_wine_sandbox_cmd,
    detect_execution_profile,
    detonate_docker,
    detonate_wine,
    submit_hatching_triage,
    submit_hybrid_analysis,
)


class TestSandboxAndRichIntel(unittest.TestCase):
    def test_docker_sandbox_command_has_all_lockdown_flags(self):
        cmd = build_docker_sandbox_cmd("triagetool-sb-test", "/tmp/sampledir", ["python3", "-I", "/sample/target"])
        joined = " ".join(cmd)
        for required in (
            "--rm",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--user=65534:65534",
            "--ipc=none",
            "--pids-limit=64",
            "--memory=256m",
            "--memory-swap=256m",
            "--cpus=0.5",
            "/tmp:rw,noexec,nosuid,nodev,size=32m",
            "/tmp/sampledir:/sample:ro",
        ):
            self.assertIn(required, joined, f"Missing Docker hardening flag: {required}")

    def test_docker_refuses_windows_pe(self):
        with self.assertRaises(ValueError) as ctx:
            detonate_docker(b"MZ\x90\x00" + b"\x00" * 64, "evil.exe")
        self.assertIn("Windows PE", str(ctx.exception))

    def test_docker_raises_when_daemon_unreachable(self):
        class FakeProc:
            returncode = 1
            stdout = ""
            stderr = "failed to connect to the docker API at unix:///var/run/docker.sock"

        elf_x64 = bytearray(64)
        elf_x64[0:6] = b"\x7fELF\x02\x01"
        elf_x64[18:20] = (0x3E).to_bytes(2, "little")
        with patch("triagetool.sandbox.shutil.which", return_value="/usr/bin/docker"), \
             patch("triagetool.sandbox.subprocess.run", return_value=FakeProc()):
            with self.assertRaises(RuntimeError) as ctx:
                detonate_docker(bytes(elf_x64), "test.elf")
            self.assertIn("not running", str(ctx.exception).lower())

    def test_sandbox_findings_rescore_artifact(self):
        base = {
            "artifact_id": "sha256:abc",
            "artifact_type": "script",
            "display_name": "run.sh",
            "risk_score": 4.5,
            "own_risk_score": 4.5,
            "confidence": 0.2,
            "verdict": "SUSPICIOUS",
            "confidence_label": "LOW",
            "recommended_action": "MANUAL_REVIEW",
            "signals": [],
            "analyzers_attempted": ["signatures"],
            "analyzers_succeeded": ["signatures"],
            "metadata": {},
            "children": [],
        }
        sb = {
            "engine": "sandbox_docker",
            "network_attempts": ["connect(203.0.113.5:4444)"],
            "suspicious_indicators": ["/etc/passwd", "curl"],
            "timed_out": False,
            "exit_code": 1,
        }
        updated = apply_sandbox_to_result_dict(base, sb, scoring_mode="noisy_or")
        self.assertGreater(updated["risk_score"], 7.5)
        self.assertIn(updated["verdict"], {"HIGH_RISK", "MALICIOUS"})
        self.assertIn("sandbox_report", updated["metadata"])

    def test_rich_virustotal_signature_and_behaviour(self):
        with tempfile.TemporaryDirectory() as td:
            cache = LookupCache(Path(td) / "vt.db")
            cfg = RuntimeConfig(vt_api_key="vt-test")
            b = ArtifactBundle(artifact_id="sha256:" + "a" * 64, artifact_type="binary", display_name="signed.exe")

            vt_file_resp = {
                "data": {
                    "attributes": {
                        "last_analysis_stats": {"malicious": 0, "suspicious": 0, "undetected": 70},
                        "signature_info": {"verified": "Signed", "signers": "Example Corp"},
                        "popular_threat_classification": {"suggested_threat_label": ""},
                        "crowdsourced_yara_results": [],
                        "times_submitted": 12,
                        "meaningful_name": "signed.exe",
                    }
                }
            }
            vt_beh_resp = {
                "data": {
                    "processes_created": ["cmd.exe /c whoami"],
                    "dns_lookups": [{"hostname": "api.example.com"}],
                }
            }
            with patch("triagetool.analyzers.threat_intel._http_json", side_effect=[vt_file_resp, vt_beh_resp]):
                _lookup_virustotal(b, "files/" + "a" * 64, "vt:file:test", cfg, cache)

            self.assertTrue(any(s.source == "authenticode_valid" for s in b.signals))
            self.assertTrue(b.metadata["intel_summary"]["virustotal"]["signed_verified"])
            self.assertEqual(b.metadata["vt_behaviour"]["processes_created"], ["cmd.exe /c whoami"])

    def test_binary_capability_grouping(self):
        # Minimal valid PE header + API strings
        pe = bytearray(0x200)
        pe[0:2] = b"MZ"
        pe[0x3C:0x40] = (0x80).to_bytes(4, "little")
        pe[0x80:0x84] = b"PE\x00\x00"
        pe[0x120:0x170] = b"VirtualAllocEx WriteProcessMemory URLDownloadToFile CryptEncrypt"
        b = ArtifactBundle(artifact_id="sha256:pe1", artifact_type="binary", display_name="tool.exe")
        analyze_pe(b, bytes(pe))
        caps = b.metadata["binary_profile"]["capabilities"]
        self.assertIn("Process Injection", caps)
        self.assertIn("Network / C2", caps)
        self.assertIn("Crypto / Ransomware", caps)

    def test_cloud_sandbox_submissions_mocked_and_strict_offline_blocked(self):
        cfg = RuntimeConfig(hybrid_analysis_api_key="ha-key", triage_api_key="tr-key")
        with patch("triagetool.sandbox._multipart_upload", return_value={"id": "j1", "sha256": "deadbeef", "finished": False, "verdict": "submitted"}):
            ha = submit_hybrid_analysis(b"MZtest", "a.exe", cfg)
            self.assertEqual(ha["engine"], "hybrid_analysis")
            self.assertIn("deadbeef", ha["report_url"])

        with patch("triagetool.sandbox._multipart_upload", return_value={"id": "251225-abc", "status": "pending"}):
            tr = submit_hatching_triage(b"MZtest", "a.exe", cfg)
            self.assertEqual(tr["engine"], "hatching_triage")
            self.assertIn("251225-abc", tr["report_url"])

        # Strict-offline client must block cloud sandbox via /api/detonate (403)
        with tempfile.TemporaryDirectory() as td:
            scfg = RuntimeConfig(online=True, cache_path=Path(td) / "s.db", hybrid_analysis_api_key="ha-key")
            srv = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(scfg))
            port = srv.server_address[1]
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                creq = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/clients",
                    data=json.dumps({"name": "LockedCo", "strict_offline": True}).encode(),
                    headers={"Content-Type": "application/json"},
                )
                cid = json.loads(urllib.request.urlopen(creq).read().decode())["client"]["id"]
                dreq = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/detonate",
                    data=json.dumps({"engine": "hybrid_analysis", "filename": "a.exe", "text": "MZ", "client_id": cid}).encode(),
                    headers={"Content-Type": "application/json"},
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(dreq)
                self.assertEqual(ctx.exception.code, 403)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_detect_execution_profile_multi_arch_and_os(self):
        # ARM64 ELF (e_machine = 0xB7, little-endian)
        arm64_elf = bytearray(64)
        arm64_elf[0:6] = b"\x7fELF\x02\x01"
        arm64_elf[18:20] = (0xB7).to_bytes(2, "little")
        p_arm = detect_execution_profile(bytes(arm64_elf), "bot.elf")
        self.assertEqual(p_arm["target_os"], "linux")
        self.assertEqual(p_arm["arch"], "aarch64")
        self.assertEqual(p_arm["qemu_user_bin"], "qemu-aarch64-static")
        self.assertEqual(p_arm["recommended_engine"], "docker")

        # MIPSEL ELF (e_machine = 0x08, little-endian)
        mipsel_elf = bytearray(64)
        mipsel_elf[0:6] = b"\x7fELF\x01\x01"
        mipsel_elf[18:20] = (0x08).to_bytes(2, "little")
        p_mips = detect_execution_profile(bytes(mipsel_elf), "mirai.elf")
        self.assertEqual(p_mips["arch"], "mipsel")
        self.assertEqual(p_mips["qemu_user_bin"], "qemu-mipsel-static")

        # SPARC ELF (e_machine = 0x02, big-endian)
        sparc_elf = bytearray(64)
        sparc_elf[0:6] = b"\x7fELF\x01\x02"
        sparc_elf[18:20] = (0x02).to_bytes(2, "big")
        p_sparc = detect_execution_profile(bytes(sparc_elf), "bot_sparc.elf")
        self.assertEqual(p_sparc["arch"], "sparc")
        self.assertEqual(p_sparc["qemu_user_bin"], "qemu-sparc-static")

        # Windows PE x64 DLL
        pe = bytearray(0x100)
        pe[0:2] = b"MZ"
        pe[0x3C:0x40] = (0x80).to_bytes(4, "little")
        pe[0x80:0x84] = b"PE\x00\x00"
        pe[0x84:0x86] = (0x8664).to_bytes(2, "little")
        pe[0x96:0x98] = (0x2000).to_bytes(2, "little")  # IMAGE_FILE_DLL
        p_dll = detect_execution_profile(bytes(pe), "evil.dll")
        self.assertEqual(p_dll["target_os"], "windows")
        self.assertEqual(p_dll["arch"], "x86_64")
        self.assertEqual(p_dll["format"], "pe_dll")
        self.assertEqual(p_dll["recommended_engine"], "wine")

        # macOS Mach-O -> cloud only
        p_mac = detect_execution_profile(b"\xcf\xfa\xed\xfe" + b"\x00" * 60, "app")
        self.assertFalse(p_mac["supported_locally"])
        self.assertEqual(p_mac["recommended_engine"], "hybrid_analysis")

    def test_wine_and_qemu_lockdown_commands(self):
        wcmd = " ".join(build_wine_sandbox_cmd("sb-wine", "/tmp/d", "wine /sample/target.exe"))
        for flag in ("--network=none", "--read-only", "--cap-drop=ALL", "--user=65534:65534", "WINEDEBUG", "/opt/wineprefix"):
            self.assertIn(flag, wcmd)

        qcmd = " ".join(build_qemu_sandbox_cmd("/tmp/ov.qcow2", "/tmp/share", "/tmp/s.log", "/tmp/qga.sock", memory_mb=2048, use_kvm=True))
        for flag in ("-nic none", "-display none", "-no-reboot", "-enable-kvm", "fat:ro:/tmp/share", "-serial file:/tmp/s.log", "virtio-serial-pci"):
            self.assertIn(flag, qcmd)

        qcmd_pcap = " ".join(build_qemu_sandbox_cmd("/tmp/ov.qcow2", "/tmp/share", "/tmp/s.log", "/tmp/qga.sock", pcap_file="/tmp/cap.pcap"))
        for flag in ("-netdev user,id=n0,restrict=on", "-object filter-dump,id=f1,netdev=n0,file=/tmp/cap.pcap"):
            self.assertIn(flag, qcmd_pcap)
        self.assertNotIn("-nic none", qcmd_pcap)

    def test_pcap_parser_and_path_traversal_guard(self):
        import struct
        from triagetool.sandbox import get_pcap_path, summarize_pcap

        self.assertIsNone(get_pcap_path("../etc/passwd"))
        self.assertIsNone(get_pcap_path("not-hex!"))

        # Craft a minimal valid Ethernet + IPv4 + TCP PCAP with 1 packet to 198.51.100.42:4444
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sample.pcap"
            ghdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
            eth = b"\x00" * 12 + b"\x08\x00"
            ip = bytearray(20)
            ip[0] = 0x45  # IPv4, IHL=5 (20 bytes)
            ip[9] = 6     # TCP
            ip[12:16] = bytes([172, 20, 0, 2])
            ip[16:20] = bytes([198, 51, 100, 42])
            tcp = struct.pack("!HHIIBBHHH", 51234, 4444, 1, 1, (5 << 4), 0x02, 8192, 0, 0)
            frame = eth + bytes(ip) + tcp
            phdr = struct.pack("<IIII", 1, 0, len(frame), len(frame))
            p.write_bytes(ghdr + phdr + frame)

            info = summarize_pcap(p)
            self.assertEqual(info["packets"], 1)
            self.assertIn("198.51.100.42:4444 (TCP)", info["endpoints"])

    def test_provision_required_and_wine_registry_scoring(self):
        with patch("triagetool.sandbox._ensure_docker_daemon", return_value="29.9.3"), \
             patch("triagetool.sandbox._docker_image_exists", return_value=False):
            with self.assertRaises(SandboxProvisionRequired) as ctx:
                detonate_wine(b"MZ" + b"\x00" * 64, "sample.exe", auto_provision=False)
            self.assertEqual(ctx.exception.kind, "wine")

        base = {
            "artifact_id": "sha256:win1",
            "artifact_type": "binary",
            "display_name": "dropper.exe",
            "risk_score": 4.5,
            "own_risk_score": 4.5,
            "confidence": 0.2,
            "verdict": "SUSPICIOUS",
            "confidence_label": "LOW",
            "recommended_action": "MANUAL_REVIEW",
            "signals": [],
            "analyzers_attempted": ["signatures"],
            "analyzers_succeeded": ["signatures"],
            "metadata": {},
            "children": [],
        }
        sb = {
            "engine": "sandbox_wine",
            "network_attempts": ["WSAConnect(203.0.113.9:443)"],
            "registry_keys": ["CurrentVersion\\Run\\Updater"],
            "suspicious_indicators": ["powershell.exe"],
            "timed_out": False,
            "exit_code": 0,
        }
        updated = apply_sandbox_to_result_dict(base, sb, scoring_mode="noisy_or")
        self.assertGreater(updated["risk_score"], 8.0)
        self.assertTrue(any(s["evidence_ref"] == "sandbox:registry" for s in updated["signals"]))

    def test_detonate_email_bundle_unpacks_hashes_checks_tips_and_executes(self):
        from email.message import EmailMessage
        from triagetool.sandbox import detonate_auto

        msg = EmailMessage()
        msg["From"] = "sender@example.invalid"
        msg["To"] = "user@example.invalid"
        msg["Subject"] = "Test bundle"
        msg.set_content("Check https://example.invalid/info")
        msg.add_attachment(b"#!/bin/sh\necho hi\n", maintype="text", subtype="x-shellscript", filename="check.sh")
        msg.add_attachment(b"plain text note", maintype="text", subtype="plain", filename="notes.txt")
        eml_bytes = msg.as_bytes()

        fake_docker = {
            "engine": "sandbox_docker",
            "runtime": "shell",
            "verdict": "suspicious",
            "exit_code": 0,
            "timed_out": False,
            "network_attempts": ["connect(198.51.100.42:80)"],
            "suspicious_indicators": [],
            "processes": [],
            "files_accessed": [],
            "stdout_preview": "hi\n",
            "stderr_preview": "",
        }
        cfg = RuntimeConfig(online=True)
        with patch("triagetool.analyzers.threat_intel.run_threat_intel", autospec=True) as mock_tip, \
             patch("triagetool.sandbox.detonate_docker", autospec=True, return_value=fake_docker) as mock_det:
            rep = detonate_auto(eml_bytes, "test.eml", cfg, engine="auto")

        self.assertEqual(rep["engine"], "sandbox_email_bundle")
        self.assertEqual(len(rep["artifacts"]), 2)
        self.assertEqual(len(rep["artifacts"][0]["sha256"]), 64)
        self.assertIn("https://example.invalid/info", rep["urls_checked"])
        self.assertTrue(mock_tip.called)
        self.assertEqual(mock_det.call_count, 1)
        self.assertEqual(rep["artifacts"][0]["detonation"]["engine"], "sandbox_docker")
        self.assertIsNone(rep["artifacts"][1]["detonation"])

    def test_dood_host_path_translation_explicit_auto_and_unmapped_error(self):
        import os
        import triagetool.sandbox as sb

        with tempfile.TemporaryDirectory() as td:
            sb_root = Path(td) / "sandbox"
            sample_dir = sb_root / "triagetool_sb_123" / "sample"
            sample_dir.mkdir(parents=True)

            # 1. Explicit TRIAGETOOL_SANDBOX_HOST_TMPDIR override maps relative path cleanly
            with patch.dict(
                os.environ,
                {
                    "TRIAGETOOL_SANDBOX_TMPDIR": str(sb_root),
                    "TRIAGETOOL_SANDBOX_HOST_TMPDIR": "/srv/host/triagetool-sandbox",
                },
                clear=False,
            ):
                mapped = sb._to_docker_host_path(sample_dir)
                self.assertEqual(mapped, "/srv/host/triagetool-sandbox/triagetool_sb_123/sample")

            # 2. Inside container without explicit override: auto-maps longest matching mount (named volume or bind)
            fake_mounts = [
                {"Type": "volume", "Source": "/var/lib/docker/volumes/triagetool_data/_data", "Destination": str(Path(td))},
                {"Type": "volume", "Source": "/var/lib/docker/volumes/triagetool_sandbox/_data", "Destination": str(sb_root)},
            ]
            with patch.dict(
                os.environ,
                {"TRIAGETOOL_SANDBOX_TMPDIR": str(sb_root), "TRIAGETOOL_SANDBOX_HOST_TMPDIR": ""},
                clear=False,
            ), patch("triagetool.sandbox._running_in_docker", return_value=True), \
               patch("triagetool.sandbox._self_container_mounts", return_value=fake_mounts):
                mapped_auto = sb._to_docker_host_path(sample_dir)
                self.assertEqual(
                    mapped_auto,
                    "/var/lib/docker/volumes/triagetool_sandbox/_data/triagetool_sb_123/sample",
                )

            # 3. Inside container with NO shared mount and NO override raises clear actionable error
            with patch.dict(
                os.environ,
                {"TRIAGETOOL_SANDBOX_TMPDIR": str(sb_root), "TRIAGETOOL_SANDBOX_HOST_TMPDIR": ""},
                clear=False,
            ), patch("triagetool.sandbox._running_in_docker", return_value=True), \
               patch("triagetool.sandbox._self_container_mounts", return_value=[]):
                with self.assertRaises(RuntimeError) as ctx:
                    sb._to_docker_host_path(sample_dir)
                self.assertIn("TRIAGETOOL_SANDBOX_HOST_TMPDIR", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
