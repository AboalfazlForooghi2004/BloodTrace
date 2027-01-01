#!/usr/bin/env bash
# Isolated lab; needs root, iproute2, tcpdump, iptables, Python3.
set -euo pipefail
if [[ $EUID != 0 ]]; then echo 'Run on a disposable Linux VM as root.' >&2; exit 2; fi
for tool in ip tcpdump iptables python3; do command -v "$tool" >/dev/null; done
BIN=$(realpath "${1:-./bloodtrace}")
OUT=$(mktemp -d "${TMPDIR:-/tmp}/bloodtrace-lab.XXXXXX")
A=bt-a-$$; R=bt-r-$$; B=bt-b-$$
pids=()
created=()
cleanup() {
  for p in "${pids[@]}"; do kill -INT "$p" 2>/dev/null || :; done
  for p in "${pids[@]}"; do wait "$p" 2>/dev/null || :; done
  for n in "${created[@]}"; do ip netns del "$n" 2>/dev/null || :; done
}
trap cleanup EXIT
# No connection to host networking; all links live within these namespaces.
for n in "$A" "$R" "$B"; do ip netns add "$n"; created+=("$n"); ip -n "$n" link set lo up; done
ip link add "ba$$" netns "$A" type veth peer name "br1$$" netns "$R"
ip link add "br2$$" netns "$R" type veth peer name "bb$$" netns "$B"
ip -n "$A" addr add 192.0.2.1/24 dev "ba$$"
ip -n "$R" addr add 192.0.2.254/24 dev "br1$$"
ip -n "$R" addr add 198.51.100.254/24 dev "br2$$"
ip -n "$B" addr add 198.51.100.1/24 dev "bb$$"
ip -n "$A" link set "ba$$" up; ip -n "$R" link set "br1$$" up
ip -n "$R" link set "br2$$" up; ip -n "$B" link set "bb$$" up
ip -n "$A" route add 198.51.100.0/24 via 192.0.2.254
ip -n "$B" route add 192.0.2.0/24 via 198.51.100.254
ip netns exec "$R" sysctl -q -w net.ipv4.ip_forward=1
ip netns exec "$R" iptables -A FORWARD -p udp --dport 9001 -j DROP
capture() {
  ip netns exec "$1" tcpdump -Z root -p -U -s0 -i "$2" -w "$OUT/$3.pcap" 'udp and (dst port 9000 or dst port 9001)' 2>"$OUT/$3.log" &
  pids+=("$!")
}
capture "$A" "ba$$" source
capture "$R" "br1$$" ingress
capture "$R" "br2$$" egress
capture "$B" "bb$$" destination
for name in source ingress egress destination; do
  for i in {1..100}; do grep -q 'listening on' "$OUT/$name.log" && break; sleep .05; done
  grep -q 'listening on' "$OUT/$name.log"
done
ip netns exec "$A" python3 - <<'PY'
import socket,time
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
for i,p in enumerate([9000,9000,9001,9000,9000,9000]):
    s.sendto(f'bloodtrace-lab-{i}'.encode(),('198.51.100.1',p))
    time.sleep(.07)
PY
sleep 1
for p in "${pids[@]}"; do kill -INT "$p"; done
for p in "${pids[@]}"; do wait "$p"; done
pids=()
"$BIN" "$OUT/source.pcap" "$OUT/ingress.pcap" "$OUT/egress.pcap" "$OUT/destination.pcap" | tee "$OUT/result.json"
python3 - "$OUT/result.json" <<'PY'
import sys,json
r=json.load(open(sys.argv[1]))
assert len(r)==3,r
assert [x['unique_matches'] for x in r]==[6,5,5],r
assert [x['left_only'] for x in r]==[0,1,0],r
assert all(x['ambiguous_keys']==0 for x in r),r
print("PASS isolated underlay router-drop test")
PY
echo "Capture evidence: $OUT"
