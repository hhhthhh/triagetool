#!/usr/bin/env python3
"""Zero-egress INetSim/FakeNet-NG-style network simulator for triagetool sandboxes.

Runs inside an isolated `--internal` Docker network sidecar. Transparently answers:
- DNS (UDP/TCP 53): A, AAAA, MX, TXT, CNAME, PTR (returns realistic TEST-NET-2 IP 198.51.100.10)
- HTTP (80) & Real TLS/HTTPS (443): passes OS connectivity checks, serves extension-appropriate
  harmless dummy payloads, and logs decrypted requests, headers, and POST bodies.
- SMTP (25), IRC (6667), FTP (21): protocol-aware responders for stealers and botnets.
- Catch-all Raw TCP (9999) & UDP (9998): captures custom binary C2 beacons on arbitrary ports.
All observed events are written as structured JSONL to FAKENET_LOG (/pcap/fakenet.jsonl).
"""

from __future__ import annotations

import json
import os
import socket
import ssl
import struct
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

SO_ORIGINAL_DST = 80  # Linux netfilter SO_ORIGINAL_DST
FAKE_IPV4 = "198.51.100.10"  # RFC 5737 TEST-NET-2 (routable-looking, never real internet)
FAKE_IPV4_BYTES = socket.inet_aton(FAKE_IPV4)
FAKE_IPV6_BYTES = socket.inet_pton(socket.AF_INET6, "2001:db8::10")

LOG_PATH = os.environ.get("FAKENET_LOG", "/pcap/fakenet.jsonl")
CERT_PATH = os.environ.get("FAKENET_CERT", "/opt/fakenet.crt")
KEY_PATH = os.environ.get("FAKENET_KEY", "/opt/fakenet.key")

_LOG_LOCK = threading.Lock()
_EVENT_COUNT = 0
_MAX_EVENTS = 250
_CONN_SEM = threading.Semaphore(32)

# Minimal valid 1x1 GIF for image requests
_DUMMY_GIF = b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"
# Minimal harmless MZ stub for .exe/.dll fetches
_DUMMY_PE = b"MZ" + b"\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff" + b"\x00" * 50 + b"This is a triagetool FakeNet dummy PE.\r\n"


def _log_event(ev: Dict[str, Any]) -> None:
    global _EVENT_COUNT
    with _LOG_LOCK:
        if _EVENT_COUNT >= _MAX_EVENTS:
            return
        _EVENT_COUNT += 1
        ev["ts"] = round(time.time(), 3)
        try:
            with open(LOG_PATH, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(ev, ensure_ascii=False) + "\n")
        except OSError:
            pass


def _orig_dst(conn: socket.socket, fallback_port: int) -> str:
    """Recover original destination IP:port before iptables REDIRECT via SO_ORIGINAL_DST."""
    try:
        raw = conn.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
        _, port = struct.unpack("!HH", raw[:4])
        ip = socket.inet_ntoa(raw[4:8])
        return f"{ip}:{port}"
    except OSError:
        try:
            ip, port = conn.getsockname()[:2]
            return f"{ip}:{port}"
        except OSError:
            return f"127.0.0.1:{fallback_port}"


# ---- Fake DNS (UDP + TCP 53) ----
_QTYPE_NAMES = {1: "A", 2: "NS", 5: "CNAME", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 255: "ANY"}


def _encode_dns_name(name: str) -> bytes:
    out = bytearray()
    for part in name.strip(".").split("."):
        b = part.encode("ascii", errors="ignore")[:63]
        if b:
            out.append(len(b))
            out.extend(b)
    out.append(0)
    return bytes(out)


def _parse_and_reply_dns(query: bytes) -> Tuple[bytes, str, str]:
    if len(query) < 12:
        return b"", "", ""
    txid = query[:2]
    idx = 12
    labels: List[str] = []
    while idx < len(query) and query[idx] != 0:
        ln = query[idx]
        if ln > 63 or idx + 1 + ln > len(query):
            break
        labels.append(query[idx + 1 : idx + 1 + ln].decode("ascii", errors="replace"))
        idx += 1 + ln
    qname = ".".join(labels)
    qtype = 1
    if idx + 5 <= len(query):
        qtype = struct.unpack("!H", query[idx + 1 : idx + 3])[0]
    question_end = min(len(query), idx + 5)
    question = query[12:question_end]
    qtype_name = _QTYPE_NAMES.get(qtype, str(qtype))

    # Build appropriate answer record
    if qtype == 28:  # AAAA
        rdata = FAKE_IPV6_BYTES
        ans_type = 28
    elif qtype == 16:  # TXT
        txt = b"v=spf1 include:fakenet.local ~all"
        rdata = bytes([len(txt)]) + txt
        ans_type = 16
    elif qtype == 15:  # MX
        rdata = struct.pack("!H", 10) + _encode_dns_name(f"mail.{qname or 'fakenet.local'}")
        ans_type = 15
    elif qtype == 5:  # CNAME
        rdata = _encode_dns_name(f"cdn.{qname or 'fakenet.local'}")
        ans_type = 5
    elif qtype == 12:  # PTR
        rdata = _encode_dns_name("host.fakenet.local")
        ans_type = 12
    else:  # Default A record
        rdata = FAKE_IPV4_BYTES
        ans_type = 1

    header = txid + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
    answer = b"\xc0\x0c" + struct.pack("!HHIH", ans_type, 1, 60, len(rdata)) + rdata
    return header + question + answer, qname, qtype_name


def _run_fake_dns_udp() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind(("127.0.0.1", 53))
    except OSError:
        return
    while True:
        try:
            data, addr = sock.recvfrom(2048)
            resp, qname, qtype = _parse_and_reply_dns(data)
            if qname:
                _log_event({"proto": "dns", "qname": qname, "qtype": qtype, "reply": FAKE_IPV4 if qtype == "A" else qtype})
            if resp:
                sock.sendto(resp, addr)
        except OSError:
            break


def _run_fake_dns_tcp() -> None:
    def _handle(conn: socket.socket) -> None:
        try:
            conn.settimeout(2.0)
            hdr = conn.recv(2)
            if len(hdr) < 2:
                return
            ln = struct.unpack("!H", hdr)[0]
            data = conn.recv(min(ln, 4096))
            resp, qname, qtype = _parse_and_reply_dns(data)
            if qname:
                _log_event({"proto": "dns", "qname": qname, "qtype": qtype, "transport": "tcp"})
            if resp:
                conn.sendall(struct.pack("!H", len(resp)) + resp)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass
            _CONN_SEM.release()

    _serve_tcp(53, _handle)


# ---- Smart HTTP / Real TLS HTTPS ----
def _build_http_response(uri: str, host: str) -> Tuple[int, str, bytes]:
    low_uri = uri.split("?", 1)[0].lower()
    low_host = host.lower()
    # OS internet connectivity checks
    if low_uri.endswith("/connecttest.txt") or "msftconnecttest" in low_host:
        return 200, "text/plain", b"Microsoft Connect Test"
    if low_uri.endswith("/ncsi.txt") or "msftncsi" in low_host:
        return 200, "text/plain", b"Microsoft NCSI"
    if low_uri.endswith("/generate_204"):
        return 204, "text/plain", b""
    if low_uri.endswith("/hotspot-detect.html"):
        return 200, "text/html", b"<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>"
    # Extension-aware harmless dummy payloads
    if low_uri.endswith((".exe", ".dll", ".scr", ".bin")):
        return 200, "application/octet-stream", _DUMMY_PE
    if low_uri.endswith((".ps1", ".bat", ".cmd", ".vbs")):
        return 200, "text/plain", b"REM triagetool FakeNet dummy script\r\n"
    if low_uri.endswith(".sh"):
        return 200, "text/plain", b"#!/bin/sh\n# triagetool FakeNet dummy script\n"
    if low_uri.endswith(".json"):
        return 200, "application/json", b'{"status":"ok","cmd":"noop","id":"fakenet-01"}'
    if low_uri.endswith((".gif", ".png", ".jpg", ".ico")):
        return 200, "image/gif", _DUMMY_GIF
    return 200, "text/html", b"<html><head><title>OK</title></head><body>OK</body></html>"


def _handle_http_conn(conn: socket.socket, *, is_tls: bool, tls_ctx: Optional[ssl.SSLContext]) -> None:
    orig = _orig_dst(conn, 443 if is_tls else 80)
    sni = ""
    try:
        conn.settimeout(2.5)
        if is_tls and tls_ctx is not None:
            try:
                conn = tls_ctx.wrap_socket(conn, server_side=True, do_handshake_on_connect=False)
                conn.do_handshake()
                sni = str(getattr(conn, "_fakenet_sni", "") or "")
            except ssl.SSLError as exc:
                sni = str(getattr(conn, "_fakenet_sni", "") or "")
                _log_event({"proto": "https", "orig_dst": orig, "sni": sni, "tls_error": str(exc)[:140]})
                return

        raw = b""
        while len(raw) < 16384:
            try:
                chunk = conn.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            raw += chunk
            if b"\r\n\r\n" in raw:
                head_part, body_part = raw.split(b"\r\n\r\n", 1)
                clen = 0
                for ln in head_part.decode("iso-8859-1", errors="replace").split("\r\n")[1:]:
                    if ln.lower().startswith("content-length:"):
                        try:
                            clen = min(8192, int(ln.split(":", 1)[1].strip()))
                        except ValueError:
                            clen = 0
                if len(body_part) >= clen:
                    break

        if not raw:
            if is_tls and sni:
                _log_event({"proto": "https", "orig_dst": orig, "sni": sni, "method": "TLS_HANDSHAKE"})
            return

        head_bytes, _, body_bytes = raw.partition(b"\r\n\r\n")
        lines = head_bytes.decode("iso-8859-1", errors="replace").split("\r\n")
        req_line = lines[0] if lines else ""
        parts = req_line.split()
        method = parts[0] if len(parts) >= 1 else "RAW"
        uri = parts[1] if len(parts) >= 2 else "/"
        headers: Dict[str, str] = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        host = headers.get("host") or sni or orig.split(":")[0]
        ua = headers.get("user-agent", "")
        body_preview = body_bytes[:1024].decode("utf-8", errors="replace").strip() if body_bytes else ""

        status, ctype, resp_body = _build_http_response(uri, host)
        reason = "No Content" if status == 204 else "OK"
        resp = (
            f"HTTP/1.1 {status} {reason}\r\n"
            f"Server: nginx/1.24.0\r\n"
            f"Content-Type: {ctype}\r\n"
            f"Content-Length: {len(resp_body)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii") + resp_body
        conn.sendall(resp)

        _log_event({
            "proto": "https" if is_tls else "http",
            "orig_dst": orig,
            "sni": sni,
            "method": method[:16],
            "host": host[:180],
            "uri": uri[:400],
            "user_agent": ua[:180],
            "body_preview": body_preview[:500],
            "status": status,
        })
    except OSError:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass
        _CONN_SEM.release()


# ---- Fake SMTP (25) ----
def _handle_smtp(conn: socket.socket) -> None:
    orig = _orig_dst(conn, 25)
    cmds: List[str] = []
    mail_from = ""
    rcpt_to: List[str] = []
    data_buf = ""
    in_data = False
    try:
        conn.settimeout(2.5)
        conn.sendall(b"220 mail.fakenet.local ESMTP Postfix\r\n")
        for _ in range(30):
            chunk = conn.recv(4096)
            if not chunk:
                break
            text = chunk.decode("utf-8", errors="replace")
            if in_data:
                data_buf += text
                if "\r\n.\r\n" in data_buf or len(data_buf) >= 2048:
                    in_data = False
                    conn.sendall(b"250 2.0.0 Ok: queued\r\n")
                continue
            for ln in text.splitlines():
                ln = ln.strip()
                if not ln:
                    continue
                cmds.append(ln[:160])
                up = ln.upper()
                if up.startswith(("EHLO", "HELO")):
                    conn.sendall(b"250-mail.fakenet.local\r\n250 AUTH PLAIN LOGIN\r\n")
                elif up.startswith("AUTH"):
                    conn.sendall(b"235 2.7.0 Authentication successful\r\n")
                elif up.startswith("MAIL FROM:"):
                    mail_from = ln[10:].strip()[:120]
                    conn.sendall(b"250 2.1.0 Ok\r\n")
                elif up.startswith("RCPT TO:"):
                    rcpt_to.append(ln[8:].strip()[:120])
                    conn.sendall(b"250 2.1.5 Ok\r\n")
                elif up == "DATA":
                    in_data = True
                    conn.sendall(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                elif up == "QUIT":
                    conn.sendall(b"221 2.0.0 Bye\r\n")
                    break
                else:
                    conn.sendall(b"250 Ok\r\n")
    except OSError:
        pass
    finally:
        if cmds or data_buf:
            _log_event({
                "proto": "smtp",
                "orig_dst": orig,
                "mail_from": mail_from,
                "rcpt_to": rcpt_to[:5],
                "commands": cmds[:10],
                "data_preview": data_buf[:400],
            })
        try:
            conn.close()
        except OSError:
            pass
        _CONN_SEM.release()


# ---- Fake IRC (6667) ----
def _handle_irc(conn: socket.socket) -> None:
    orig = _orig_dst(conn, 6667)
    nick = ""
    channels: List[str] = []
    lines_seen: List[str] = []
    try:
        conn.settimeout(2.5)
        conn.sendall(b":irc.fakenet.local NOTICE * :*** Looking up your hostname...\r\n")
        for _ in range(25):
            chunk = conn.recv(2048)
            if not chunk:
                break
            for ln in chunk.decode("utf-8", errors="replace").splitlines():
                ln = ln.strip()
                if not ln:
                    continue
                lines_seen.append(ln[:160])
                up = ln.upper()
                if up.startswith("NICK "):
                    nick = ln[5:].strip()[:40]
                    conn.sendall(f":irc.fakenet.local 001 {nick} :Welcome to FakeNet IRC\r\n".encode("utf-8"))
                elif up.startswith("PING "):
                    conn.sendall(f"PONG {ln[5:]}\r\n".encode("utf-8"))
                elif up.startswith("JOIN "):
                    ch = ln[5:].strip().split()[0][:60]
                    channels.append(ch)
                    conn.sendall(f":{nick or 'bot'}!u@h JOIN {ch}\r\n".encode("utf-8"))
                elif up.startswith("QUIT"):
                    break
    except OSError:
        pass
    finally:
        if lines_seen:
            _log_event({"proto": "irc", "orig_dst": orig, "nick": nick, "channels": channels[:6], "messages": lines_seen[:10]})
        try:
            conn.close()
        except OSError:
            pass
        _CONN_SEM.release()


# ---- Fake FTP (21) ----
def _handle_ftp(conn: socket.socket) -> None:
    orig = _orig_dst(conn, 21)
    user = ""
    password = ""
    cmds: List[str] = []
    try:
        conn.settimeout(2.5)
        conn.sendall(b"220 FakeNet FTP Server ready.\r\n")
        for _ in range(20):
            chunk = conn.recv(1024)
            if not chunk:
                break
            for ln in chunk.decode("utf-8", errors="replace").splitlines():
                ln = ln.strip()
                if not ln:
                    continue
                cmds.append(ln[:140])
                up = ln.upper()
                if up.startswith("USER "):
                    user = ln[5:].strip()[:80]
                    conn.sendall(b"331 Password required.\r\n")
                elif up.startswith("PASS "):
                    password = ln[5:].strip()[:80]
                    conn.sendall(b"230 User logged in.\r\n")
                elif up.startswith("QUIT"):
                    conn.sendall(b"221 Goodbye.\r\n")
                    break
                else:
                    conn.sendall(b"200 Command okay.\r\n")
    except OSError:
        pass
    finally:
        if cmds:
            _log_event({"proto": "ftp", "orig_dst": orig, "user": user, "password": password, "commands": cmds[:10]})
        try:
            conn.close()
        except OSError:
            pass
        _CONN_SEM.release()


# ---- Catch-all Raw TCP (9999) & Raw UDP (9998) ----
def _handle_raw_tcp(conn: socket.socket) -> None:
    orig = _orig_dst(conn, 9999)
    try:
        conn.settimeout(2.0)
        try:
            data = conn.recv(1024)
        except socket.timeout:
            data = b""
        try:
            conn.sendall(b"OK\r\n")
        except OSError:
            pass
        ascii_preview = "".join(chr(b) if 32 <= b <= 126 else "." for b in data[:160])
        _log_event({
            "proto": "tcp_raw",
            "orig_dst": orig,
            "bytes": len(data),
            "payload_ascii": ascii_preview,
            "payload_hex": data[:64].hex(),
        })
    except OSError:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass
        _CONN_SEM.release()


def _run_raw_udp() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind(("127.0.0.1", 9998))
    except OSError:
        return
    while True:
        try:
            data, addr = sock.recvfrom(2048)
            ascii_preview = "".join(chr(b) if 32 <= b <= 126 else "." for b in data[:160])
            _log_event({
                "proto": "udp_raw",
                "src": f"{addr[0]}:{addr[1]}",
                "orig_dst": "udp_redirected",
                "bytes": len(data),
                "payload_ascii": ascii_preview,
                "payload_hex": data[:64].hex(),
            })
            sock.sendto(b"OK\n", addr)
        except OSError:
            break


def _serve_tcp(port: int, handler: Any) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind(("0.0.0.0", port))
        srv.listen(32)
    except OSError:
        return
    while True:
        try:
            conn, _ = srv.accept()
            if _CONN_SEM.acquire(blocking=False):
                threading.Thread(target=handler, args=(conn,), daemon=True).start()
            else:
                try:
                    conn.close()
                except OSError:
                    pass
        except OSError:
            break


def main() -> None:
    tls_ctx: Optional[ssl.SSLContext] = None
    if os.path.isfile(CERT_PATH) and os.path.isfile(KEY_PATH):
        try:
            tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls_ctx.load_cert_chain(certfile=CERT_PATH, keyfile=KEY_PATH)

            def _thread_safe_sni(sock: Any, server_name: Optional[str], _ctx: Any) -> None:
                try:
                    sock._fakenet_sni = server_name or ""
                except Exception:
                    pass

            tls_ctx.sni_callback = _thread_safe_sni
        except Exception:
            tls_ctx = None

    _log_event({
        "proto": "meta",
        "transparent_redirect": os.environ.get("FAKENET_REDIRECT") == "1",
        "tls_ready": tls_ctx is not None,
        "fake_ip": FAKE_IPV4,
    })

    threading.Thread(target=_run_fake_dns_udp, daemon=True).start()
    threading.Thread(target=_run_fake_dns_tcp, daemon=True).start()
    threading.Thread(target=_serve_tcp, args=(80, lambda c: _handle_http_conn(c, is_tls=False, tls_ctx=None)), daemon=True).start()
    threading.Thread(target=_serve_tcp, args=(443, lambda c: _handle_http_conn(c, is_tls=True, tls_ctx=tls_ctx)), daemon=True).start()
    threading.Thread(target=_serve_tcp, args=(25, _handle_smtp), daemon=True).start()
    threading.Thread(target=_serve_tcp, args=(21, _handle_ftp), daemon=True).start()
    threading.Thread(target=_serve_tcp, args=(6667, _handle_irc), daemon=True).start()
    threading.Thread(target=_serve_tcp, args=(9999, _handle_raw_tcp), daemon=True).start()
    threading.Thread(target=_run_raw_udp, daemon=True).start()

    threading.Event().wait()


if __name__ == "__main__":
    main()
