#!/bin/sh
# Configure zero-egress transparent traffic interception inside the isolated --internal netns.
# Malware container stays cap-drop=ALL; only this trusted sidecar sets up in-namespace REDIRECT rules.

REDIRECT_OK=0

# Create a dummy interface + default route so connections to arbitrary hardcoded IPs
# pass kernel routing lookup and enter iptables OUTPUT NAT (instead of failing ENETUNREACH).
if ip link add fakenet0 type dummy 2>/dev/null; then
  ip addr add 10.254.254.1/24 dev fakenet0 2>/dev/null || true
  ip link set fakenet0 up 2>/dev/null || true
  ip route replace default dev fakenet0 2>/dev/null || true
fi

IPT=""
if command -v iptables >/dev/null 2>&1 && iptables -n -t nat -L OUTPUT >/dev/null 2>&1; then
  IPT="iptables"
elif command -v iptables-legacy >/dev/null 2>&1 && iptables-legacy -n -t nat -L OUTPUT >/dev/null 2>&1; then
  IPT="iptables-legacy"
fi

if [ -n "$IPT" ]; then
  # Insert at top of OUTPUT (before Docker's DOCKER_OUTPUT rule for 127.0.0.11)
  $IPT -t nat -I OUTPUT 1 -p udp -d 127.0.0.11 --dport 53 -j REDIRECT --to-ports 53 2>/dev/null || true
  $IPT -t nat -I OUTPUT 1 -p tcp -d 127.0.0.11 --dport 53 -j REDIRECT --to-ports 53 2>/dev/null || true
  # Never redirect replies destined back to our own local fakenet0 IP
  $IPT -t nat -A OUTPUT -d 10.254.254.0/24 -j RETURN 2>/dev/null || true
  # Redirect all non-loopback traffic transparently to local FakeNet listeners
  # DNS (UDP + TCP 53)
  $IPT -t nat -A OUTPUT -p udp ! -d 127.0.0.0/8 --dport 53 -j REDIRECT --to-ports 53 2>/dev/null || true
  $IPT -t nat -A OUTPUT -p tcp ! -d 127.0.0.0/8 --dport 53 -j REDIRECT --to-ports 53 2>/dev/null || true
  # HTTP (80, 8080, 8000, 8888)
  for p in 80 8080 8000 8888; do
    $IPT -t nat -A OUTPUT -p tcp ! -d 127.0.0.0/8 --dport "$p" -j REDIRECT --to-ports 80 2>/dev/null || true
  done
  # HTTPS / TLS (443, 8443)
  for p in 443 8443; do
    $IPT -t nat -A OUTPUT -p tcp ! -d 127.0.0.0/8 --dport "$p" -j REDIRECT --to-ports 443 2>/dev/null || true
  done
  # SMTP (25, 587)
  for p in 25 587; do
    $IPT -t nat -A OUTPUT -p tcp ! -d 127.0.0.0/8 --dport "$p" -j REDIRECT --to-ports 25 2>/dev/null || true
  done
  # FTP (21)
  $IPT -t nat -A OUTPUT -p tcp ! -d 127.0.0.0/8 --dport 21 -j REDIRECT --to-ports 21 2>/dev/null || true
  # IRC (6667, 6668, 6669)
  for p in 6667 6668 6669; do
    $IPT -t nat -A OUTPUT -p tcp ! -d 127.0.0.0/8 --dport "$p" -j REDIRECT --to-ports 6667 2>/dev/null || true
  done
  # Catch-all raw TCP & UDP beacons on any other port
  $IPT -t nat -A OUTPUT -p tcp ! -d 127.0.0.0/8 -j REDIRECT --to-ports 9999 2>/dev/null || true
  $IPT -t nat -A OUTPUT -p udp ! -d 127.0.0.0/8 -j REDIRECT --to-ports 9998 2>/dev/null || true
  REDIRECT_OK=1
fi

export FAKENET_REDIRECT="$REDIRECT_OK"
export FAKENET_LOG="/pcap/fakenet.jsonl"

python3 /opt/sinkhole.py &
exec tcpdump -i any -s 0 -U -w /pcap/capture.pcap
