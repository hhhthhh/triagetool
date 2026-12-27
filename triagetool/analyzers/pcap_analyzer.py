"""Safe, pure-stdlib PCAP & PCAPNG binary parser for IOC extraction, noise reduction, and triage scoring.

Safely decodes:
  - L2: Ethernet (with 802.1Q VLAN), Raw IP, Linux SLL (113), Linux SLL2 (276)
  - L3: IPv4, IPv6
  - L4: TCP, UDP, ICMP
  - L7: DNS queries (with pointer-loop guard), HTTP requests (method/host/URI/UA), TLS ClientHello SNI

Noise reduction:
  - Filters loopback, link-local, multicast, broadcast, mDNS (5353), SSDP (1900),
    LLMNR (5355), NetBIOS (137/138), *.local, *.arpa, and XML/CDN noise domains.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import struct
from collections import Counter
from typing import Any, Dict, Iterator, List, Optional, Tuple

from ..config import category_weight
from ..models.signals import ArtifactBundle, Signal

MAX_PCAP_PACKETS = 50000
NOISE_UDP_PORTS = {137, 138, 1900, 5353, 5355}
SUSPICIOUS_PORTS = {23, 2323, 4444, 1337, 5555, 6667, 6697, 8081, 9001, 31337}
NOISE_DOMAIN_SUFFIXES = (".local", ".lan", ".home", ".arpa", ".internal", ".localhost")
SUSP_UA_RE = re.compile(r"(?i)\b(?:curl|wget|python-requests|python-urllib|powershell|go-http-client|masscan|zgrab|mirai)\b")
SUSP_URI_EXT_RE = re.compile(r"(?i)\.(?:exe|dll|elf|bin|sh|ps1|bat|vbs|scr|msi|hta|mips|arm|sparc)(?:\?|$)")
HTTP_REQ_RE = re.compile(rb"^(GET|POST|PUT|HEAD|DELETE|OPTIONS)\s+([^\r\n\s]{1,512})\s+HTTP/1\.[01]\r?\n")


def _is_noise_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    return bool(ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_link_local or ip_str == "255.255.255.255")


def _is_public_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return bool(ip.is_global and not ip.is_private and not ip.is_multicast and not ip.is_loopback)
    except ValueError:
        return False


def _is_noise_domain(dom: str) -> bool:
    d = dom.lower().strip(".")
    if not d or "." not in d or len(d) > 253:
        return True
    if any(d.endswith(sfx) for sfx in NOISE_DOMAIN_SUFFIXES):
        return True
    if not re.fullmatch(r"[a-z0-9._-]+", d):
        return True
    return False


def _iter_pcap_frames(data: bytes) -> Iterator[Tuple[int, bytes]]:
    """Yield (linktype, raw_frame) safely from classic PCAP or PCAPNG bytes."""
    size = len(data)
    if size < 24:
        return
    magic = data[:4]

    # Classic libpcap
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
        linktype = struct.unpack(f"{endian}I", data[20:24])[0]
        off = 24
        count = 0
        while off + 16 <= size and count < MAX_PCAP_PACKETS:
            _, _, incl_len, _ = struct.unpack(f"{endian}IIII", data[off : off + 16])
            off += 16
            if incl_len == 0 or incl_len > 65535 or off + incl_len > size:
                break
            yield linktype, data[off : off + incl_len]
            off += incl_len
            count += 1
        return

    # PCAPNG (Section Header Block 0x0A0D0D0A)
    if magic == b"\x0a\x0d\x0d\x0a":
        if size < 28:
            return
        bom = data[8:12]
        endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else (">" if bom == b"\x1a\x2b\x3c\x4d" else "<")
        off = 0
        if_linktypes: List[int] = []
        count = 0
        while off + 12 <= size and count < MAX_PCAP_PACKETS:
            btype, blen = struct.unpack(f"{endian}II", data[off : off + 8])
            if blen < 12 or off + blen > size:
                break
            body = data[off + 8 : off + blen - 4]
            if btype == 0x00000001 and len(body) >= 2:  # Interface Description Block
                lt = struct.unpack(f"{endian}H", body[:2])[0]
                if_linktypes.append(lt)
            elif btype == 0x00000006 and len(body) >= 20:  # Enhanced Packet Block
                if_id, _, _, cap_len, _ = struct.unpack(f"{endian}IIIII", body[:20])
                if cap_len > 0 and 20 + cap_len <= len(body):
                    lt = if_linktypes[if_id] if if_id < len(if_linktypes) else 1
                    yield lt, body[20 : 20 + cap_len]
                    count += 1
            off += blen


def _decode_l3(linktype: int, frame: bytes) -> Tuple[Optional[int], bytes]:
    """Return (ethertype, l3_payload) with strict bounds checks."""
    n = len(frame)
    if linktype == 1:  # Ethernet
        if n < 14:
            return None, b""
        etype = struct.unpack("!H", frame[12:14])[0]
        off = 14
        # Strip up to 2 802.1Q / QinQ VLAN tags
        for _ in range(2):
            if etype in (0x8100, 0x88A8) and off + 4 <= n:
                etype = struct.unpack("!H", frame[off + 2 : off + 4])[0]
                off += 4
            else:
                break
        return etype, frame[off:]
    if linktype == 113:  # Linux SLL
        if n < 16:
            return None, b""
        return struct.unpack("!H", frame[14:16])[0], frame[16:]
    if linktype == 276:  # Linux SLL2
        if n < 20:
            return None, b""
        return struct.unpack("!H", frame[0:2])[0], frame[20:]
    if linktype in (101, 12):  # Raw IP
        if n < 1:
            return None, b""
        ver = frame[0] >> 4
        return (0x0800 if ver == 4 else (0x86DD if ver == 6 else None)), frame
    return None, b""


def _read_dns_name(pkt: bytes, offset: int) -> Tuple[str, int]:
    """Safely decode an RFC 1035 DNS name with compression pointer loop protection."""
    labels: List[str] = []
    pos = offset
    jumped = False
    end_pos = offset
    seen: set[int] = set()
    n = len(pkt)
    for _ in range(64):
        if pos >= n or pos in seen:
            break
        seen.add(pos)
        length = pkt[pos]
        if length == 0:
            if not jumped:
                end_pos = pos + 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= n:
                break
            ptr = ((length & 0x3F) << 8) | pkt[pos + 1]
            if not jumped:
                end_pos = pos + 2
                jumped = True
            pos = ptr
        elif length <= 63 and pos + 1 + length <= n:
            labels.append(pkt[pos + 1 : pos + 1 + length].decode("ascii", errors="ignore"))
            pos += 1 + length
            if not jumped:
                end_pos = pos
        else:
            break
    return ".".join(labels).lower(), end_pos


def _parse_dns_query(payload: bytes) -> Optional[str]:
    if len(payload) < 13:
        return None
    qdcount = struct.unpack("!H", payload[4:6])[0]
    if qdcount < 1 or qdcount > 16:
        return None
    name, _ = _read_dns_name(payload, 12)
    return name if name else None


def _parse_tls_sni(payload: bytes) -> Optional[str]:
    """Safely extract TLS ClientHello Server Name Indication (extension 0x0000)."""
    n = len(payload)
    if n < 48 or payload[0] != 0x16 or payload[5] != 0x01:  # Handshake + ClientHello
        return None
    pos = 43  # Record(5) + HandshakeHdr(4) + Version(2) + Random(32)
    if pos >= n:
        return None
    sid_len = payload[pos]
    pos += 1 + sid_len
    if pos + 2 > n:
        return None
    cs_len = struct.unpack("!H", payload[pos : pos + 2])[0]
    pos += 2 + cs_len
    if pos >= n:
        return None
    cm_len = payload[pos]
    pos += 1 + cm_len
    if pos + 2 > n:
        return None
    ext_total = struct.unpack("!H", payload[pos : pos + 2])[0]
    pos += 2
    end = min(n, pos + ext_total)
    while pos + 4 <= end:
        ext_type, ext_len = struct.unpack("!HH", payload[pos : pos + 4])
        pos += 4
        if pos + ext_len > end:
            break
        if ext_type == 0x0000 and ext_len >= 5:
            # Server Name List: list_len(2) + name_type(1) + name_len(2) + host
            name_type = payload[pos + 2]
            name_len = struct.unpack("!H", payload[pos + 3 : pos + 5])[0]
            if name_type == 0 and pos + 5 + name_len <= pos + ext_len:
                return payload[pos + 5 : pos + 5 + name_len].decode("ascii", errors="ignore").lower()
        pos += ext_len
    return None


def _parse_http_request(payload: bytes) -> Optional[Dict[str, str]]:
    m = HTTP_REQ_RE.match(payload)
    if not m:
        return None
    method = m.group(1).decode("ascii", errors="ignore")
    uri = m.group(2).decode("ascii", errors="ignore")
    head = payload[:2048].decode("latin-1", errors="ignore")
    host = ""
    ua = ""
    for line in head.splitlines()[1:25]:
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        kl = k.strip().lower()
        if kl == "host":
            host = v.strip()[:200]
        elif kl == "user-agent":
            ua = v.strip()[:200]
    return {"method": method, "host": host, "uri": uri[:256], "user_agent": ua}


def parse_pcap_bytes(data: bytes) -> Dict[str, Any]:
    """Decode PCAP/PCAPNG bytes into noise-reduced flows, DNS, TLS SNI, HTTP requests, and IOCs."""
    total_packets = 0
    noise_filtered = 0
    malformed = 0
    proto_counts: Counter[str] = Counter()
    endpoint_counts: Counter[str] = Counter()
    syn_dst_ips: Counter[str] = Counter()

    dns_domains: set[str] = set()
    tls_snis: set[str] = set()
    http_reqs: List[Dict[str, str]] = []
    http_seen: set[str] = set()
    external_ips: set[str] = set()
    urls: set[str] = set()
    suspicious_ports_hit: set[str] = set()
    suspicious_uas: set[str] = set()
    payload_downloads: set[str] = set()

    for linktype, frame in _iter_pcap_frames(data):
        total_packets += 1
        etype, l3 = _decode_l3(linktype, frame)
        if etype is None or not l3:
            malformed += 1
            continue

        proto = 0
        src_ip = ""
        dst_ip = ""
        l4 = b""

        if etype == 0x0800:  # IPv4
            if len(l3) < 20 or (l3[0] >> 4) != 4:
                malformed += 1
                continue
            ihl = (l3[0] & 0x0F) * 4
            if ihl < 20 or ihl > len(l3):
                malformed += 1
                continue
            proto = l3[9]
            src_ip = socket.inet_ntoa(l3[12:16])
            dst_ip = socket.inet_ntoa(l3[16:20])
            l4 = l3[ihl:]
        elif etype == 0x86DD:  # IPv6
            if len(l3) < 40 or (l3[0] >> 4) != 6:
                malformed += 1
                continue
            proto = l3[6]
            src_ip = socket.inet_ntop(socket.AF_INET6, l3[8:24])
            dst_ip = socket.inet_ntop(socket.AF_INET6, l3[24:40])
            l4 = l3[40:]
        else:
            noise_filtered += 1
            continue

        if _is_noise_ip(dst_ip) and _is_noise_ip(src_ip):
            noise_filtered += 1
            continue

        if proto == 6:  # TCP
            proto_counts["TCP"] += 1
            if len(l4) < 20:
                malformed += 1
                continue
            sport, dport = struct.unpack("!HH", l4[:4])
            data_off = ((l4[12] >> 4) * 4)
            flags = l4[13]
            if data_off < 20 or data_off > len(l4):
                malformed += 1
                continue
            app = l4[data_off:]

            if not _is_noise_ip(dst_ip):
                ep = f"{dst_ip}:{dport} (TCP)"
                endpoint_counts[ep] += 1
                if _is_public_ip(dst_ip):
                    external_ips.add(dst_ip)
                if (flags & 0x02) and not (flags & 0x10):  # SYN without ACK
                    syn_dst_ips[dst_ip] += 1
                if dport in SUSPICIOUS_PORTS:
                    suspicious_ports_hit.add(ep)

            if app:
                sni = _parse_tls_sni(app)
                if sni and not _is_noise_domain(sni):
                    tls_snis.add(sni)
                hreq = _parse_http_request(app)
                if hreq:
                    host = hreq["host"] or dst_ip
                    url = f"http://{host}{hreq['uri']}"
                    key = f"{hreq['method']} {url}"
                    if key not in http_seen and len(http_reqs) < 20:
                        http_seen.add(key)
                        http_reqs.append(hreq)
                    if not _is_noise_ip(host):
                        urls.add(url)
                    if hreq["host"] and not _is_noise_domain(hreq["host"].split(":")[0]):
                        dns_domains.add(hreq["host"].split(":")[0].lower())
                    if hreq["user_agent"] and SUSP_UA_RE.search(hreq["user_agent"]):
                        suspicious_uas.add(hreq["user_agent"][:80])
                    if SUSP_URI_EXT_RE.search(hreq["uri"]):
                        payload_downloads.add(url[:160])

        elif proto == 17:  # UDP
            proto_counts["UDP"] += 1
            if len(l4) < 8:
                malformed += 1
                continue
            sport, dport = struct.unpack("!HH", l4[:4])
            if sport in NOISE_UDP_PORTS or dport in NOISE_UDP_PORTS:
                noise_filtered += 1
                continue
            app = l4[8:]
            if not _is_noise_ip(dst_ip):
                endpoint_counts[f"{dst_ip}:{dport} (UDP)"] += 1
                if _is_public_ip(dst_ip):
                    external_ips.add(dst_ip)
            if (dport == 53 or sport == 53) and app:
                qname = _parse_dns_query(app)
                if qname and not _is_noise_domain(qname):
                    dns_domains.add(qname)
        elif proto == 1:
            proto_counts["ICMP"] += 1
        else:
            noise_filtered += 1

    all_domains = sorted(dns_domains | tls_snis)[:30]
    top_endpoints = [ep for ep, _cnt in endpoint_counts.most_common(15)]

    return {
        "bytes": len(data),
        "packets": total_packets,
        "noise_filtered": noise_filtered,
        "malformed_packets": malformed,
        "protocols": dict(proto_counts),
        "endpoints": top_endpoints,
        "external_ips": sorted(external_ips)[:30],
        "dns_queries": sorted(dns_domains)[:25],
        "tls_sni": sorted(tls_snis)[:25],
        "domains": all_domains,
        "urls": sorted(urls)[:25],
        "http_requests": http_reqs,
        "suspicious_ports": sorted(suspicious_ports_hit)[:10],
        "suspicious_user_agents": sorted(suspicious_uas)[:6],
        "payload_downloads": sorted(payload_downloads)[:10],
        "syn_targets": len(syn_dst_ips),
    }


def analyze_pcap(bundle: ArtifactBundle, data: bytes) -> Dict[str, Any]:
    """Analyze a standalone PCAP/PCAPNG artifact, populate bundle IOCs/metadata, and emit signals."""
    parsed = parse_pcap_bytes(data)
    bundle.metadata["pcap_summary"] = parsed
    iocs = bundle.metadata.setdefault("iocs", {})
    iocs["ips"] = sorted(set(iocs.get("ips") or []) | set(parsed["external_ips"]))
    iocs["domains"] = sorted(set(iocs.get("domains") or []) | set(parsed["domains"]))
    iocs["urls"] = sorted(set(iocs.get("urls") or []) | set(parsed["urls"]))

    prefix = bundle.artifact_id[:12]
    added_mal = False

    if parsed["payload_downloads"]:
        added_mal = True
        bundle.add_signal(
            Signal(
                signal_id=f"{prefix}:pcap_payload_dl",
                category="behavioral",
                source="pcap_analysis",
                title=f"PCAP: Cleartext Executable/Script Download ({len(parsed['payload_downloads'])})",
                description=f"Observed HTTP download of executable/script URI: {', '.join(parsed['payload_downloads'][:3])}",
                severity=0.82,
                weight=category_weight("pcap", "behavioral"),
                reliability=0.90,
                direction="malicious",
                evidence_ref="pcap:http_download",
            )
        )
    if parsed["suspicious_ports"]:
        added_mal = True
        bundle.add_signal(
            Signal(
                signal_id=f"{prefix}:pcap_susp_ports",
                category="behavioral",
                source="pcap_analysis",
                title=f"PCAP: Suspicious C2 / Brute-Force Port Traffic ({len(parsed['suspicious_ports'])})",
                description=f"Traffic observed to high-risk ports: {', '.join(parsed['suspicious_ports'][:4])}",
                severity=0.72,
                weight=category_weight("pcap", "behavioral"),
                reliability=0.84,
                direction="malicious",
                evidence_ref="pcap:ports",
            )
        )
    if parsed["suspicious_user_agents"]:
        added_mal = True
        bundle.add_signal(
            Signal(
                signal_id=f"{prefix}:pcap_susp_ua",
                category="anomaly",
                source="pcap_analysis",
                title=f"PCAP: Non-Browser / Scripted HTTP User-Agent ({parsed['suspicious_user_agents'][0]})",
                description=f"Observed scripted HTTP User-Agent(s): {', '.join(parsed['suspicious_user_agents'][:3])}",
                severity=0.58,
                weight=category_weight("pcap", "anomaly"),
                reliability=0.80,
                direction="malicious",
                evidence_ref="pcap:http_ua",
            )
        )
    if parsed["syn_targets"] >= 15:
        added_mal = True
        bundle.add_signal(
            Signal(
                signal_id=f"{prefix}:pcap_portscan",
                category="behavioral",
                source="pcap_analysis",
                title=f"PCAP: Potential Scanning / Fan-Out ({parsed['syn_targets']} distinct SYN targets)",
                description="High count of unique TCP SYN destination IPs indicates scanning or worm propagation.",
                severity=0.75,
                weight=category_weight("pcap", "behavioral"),
                reliability=0.85,
                direction="malicious",
                evidence_ref="pcap:syn_fanout",
            )
        )
    if not added_mal and parsed["packets"] > 0:
        bundle.add_signal(
            Signal(
                signal_id=f"{prefix}:pcap_clean",
                category="static_analysis",
                source="pcap_analysis",
                title=f"PCAP Parsed Cleanly ({parsed['packets']} packets, {parsed['noise_filtered']} noise filtered)",
                description=f"Extracted {len(parsed['domains'])} domain(s), {len(parsed['external_ips'])} external IP(s), {len(parsed['http_requests'])} HTTP request(s) with no obvious malicious patterns.",
                severity=0.45,
                weight=0.70,
                reliability=0.82,
                direction="benign",
                evidence_ref="pcap:summary",
                metadata={"baseline_clean": True},
            )
        )
    bundle.mark_succeeded("pcap_analysis")
    return parsed
