"""Unit tests for the safe pure-stdlib PCAP/PCAPNG parser pipeline."""

import socket
import struct
import unittest

from triagetool.analyzers.pcap_analyzer import parse_pcap_bytes
from triagetool.config import RuntimeConfig
from triagetool.pipeline import triage_bytes


def _eth_ipv4(src: str, dst: str, proto: int, l4: bytes, vlan: bool = False) -> bytes:
    ip = bytearray(20)
    ip[0] = 0x45
    ip[2:4] = struct.pack("!H", 20 + len(l4))
    ip[9] = proto
    ip[12:16] = socket.inet_aton(src)
    ip[16:20] = socket.inet_aton(dst)
    if vlan:
        eth = b"\x00" * 12 + b"\x81\x00\x00\x0a\x08\x00"
    else:
        eth = b"\x00" * 12 + b"\x08\x00"
    return eth + bytes(ip) + l4


def _tcp(sport: int, dport: int, payload: bytes = b"", flags: int = 0x18) -> bytes:
    hdr = struct.pack("!HHIIBBHHH", sport, dport, 1, 1, (5 << 4), flags, 8192, 0, 0)
    return hdr + payload


def _udp(sport: int, dport: int, payload: bytes) -> bytes:
    hdr = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    return hdr + payload


def _build_pcap(frames: list[bytes], linktype: int = 1) -> bytes:
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)]
    for i, fr in enumerate(frames, 1):
        out.append(struct.pack("<IIII", i, 0, len(fr), len(fr)) + fr)
    return b"".join(out)


def _dns_query_pkt(domain: str) -> bytes:
    hdr = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
    return hdr + qname + struct.pack("!HH", 1, 1)


def _tls_client_hello(sni: str) -> bytes:
    sni_b = sni.encode("ascii")
    sni_list = struct.pack("!BH", 0, len(sni_b)) + sni_b
    sni_ext_data = struct.pack("!H", len(sni_list)) + sni_list
    ext = struct.pack("!HH", 0x0000, len(sni_ext_data)) + sni_ext_data
    body = (
        b"\x03\x03"  # TLS 1.2
        + b"\x00" * 32  # Random
        + b"\x00"  # Session ID len 0
        + struct.pack("!H", 2) + b"\x13\x01"  # Cipher suite
        + b"\x01\x00"  # Compression
        + struct.pack("!H", len(ext)) + ext
    )
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


class TestPcapPipeline(unittest.TestCase):
    def test_extracts_dns_http_tls_sni_and_filters_noise(self):
        frames = [
            # 1. VLAN-tagged DNS query to C2 domain
            _eth_ipv4("10.0.0.5", "8.8.8.8", 17, _udp(50000, 53, _dns_query_pkt("c2-beacon.example.com")), vlan=True),
            # 2. HTTP executable download with curl UA
            _eth_ipv4(
                "10.0.0.5",
                "198.51.100.42",
                6,
                _tcp(51000, 80, b"GET /drop/stage.exe HTTP/1.1\r\nHost: dl.example.com\r\nUser-Agent: curl/8.5.0\r\n\r\n"),
            ),
            # 3. TLS ClientHello with SNI
            _eth_ipv4("10.0.0.5", "203.0.113.9", 6, _tcp(51001, 443, _tls_client_hello("tls-c2.example.org"))),
            # 4. Suspicious C2 port 4444
            _eth_ipv4("10.0.0.5", "198.51.100.42", 6, _tcp(51002, 4444, b"", flags=0x02)),
            # 5. Noise: mDNS multicast to 224.0.0.251:5353 (*.local)
            _eth_ipv4("10.0.0.5", "224.0.0.251", 17, _udp(5353, 5353, _dns_query_pkt("printer.local"))),
            # 6. Noise: loopback
            _eth_ipv4("127.0.0.1", "127.0.0.1", 6, _tcp(1234, 8080, b"hi")),
        ]
        raw = _build_pcap(frames)
        parsed = parse_pcap_bytes(raw)

        self.assertEqual(parsed["packets"], 6)
        self.assertGreaterEqual(parsed["noise_filtered"], 2)
        self.assertIn("c2-beacon.example.com", parsed["dns_queries"])
        self.assertIn("tls-c2.example.org", parsed["tls_sni"])
        self.assertNotIn("printer.local", parsed["dns_queries"])
        self.assertIn("http://dl.example.com/drop/stage.exe", parsed["payload_downloads"])
        self.assertIn("curl/8.5.0", parsed["suspicious_user_agents"])
        self.assertIn("198.51.100.42:4444 (TCP)", parsed["suspicious_ports"])

        # End-to-end triage_bytes pipeline
        res = triage_bytes(raw, filename="incident.pcap", cfg=RuntimeConfig(online=False))
        self.assertEqual(res.artifact_type, "pcap")
        self.assertGreaterEqual(res.risk_score, 7.0)
        self.assertIn("c2-beacon.example.com", res.metadata["iocs"]["domains"])

    def test_malformed_truncated_and_dns_pointer_loop_never_crash(self):
        # DNS packet with self-referential compression pointer loop (0xC0 0x0C)
        loop_dns = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c\x00\x01\x00\x01"
        frames = [
            b"\x00\x01\x02",  # truncated L2
            _eth_ipv4("10.0.0.1", "8.8.8.8", 17, _udp(12345, 53, loop_dns)),
            b"\x00" * 12 + b"\x08\x00\x45\x00\x00",  # truncated IPv4
        ]
        parsed = parse_pcap_bytes(_build_pcap(frames))
        self.assertEqual(parsed["packets"], 3)
        self.assertGreaterEqual(parsed["malformed_packets"], 2)


if __name__ == "__main__":
    unittest.main()
