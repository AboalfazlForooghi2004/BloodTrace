#!/usr/bin/env bash
# Isolated IPv4/IPv6 real forwarding and a deliberate firewall drop; no host interfaces.
set -euo pipefail
[[ $EUID == 0 ]] || { echo 'Run on disposable Linux VM with sudo'; exit 2; }
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=$(realpath "${1:-$ROOT/bloodtrace}")
OUT=${BLOODTRACE_LAB_OUT:-$(mktemp -d)}
mkdir -p "$OUT"
A=bl-a-$$; R=bl-r-$$; B=bl-b-$$
ns=(); pid=''
cleanup() {
  if [[ -n $pid ]]; then kill -TERM "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; fi
  for n in "${ns[@]}"; do ip netns del "$n" 2>/dev/null || :; done
  echo "Evidence: $OUT"
}
trap cleanup EXIT
for n in "$A" "$R" "$B"; do ip netns add "$n"; ns+=("$n"); ip -n "$n" link set lo up; done
ip link add a0 netns "$A" type veth peer name r0 netns "$R"
ip link add r1 netns "$R" type veth peer name b0 netns "$B"
for pair in "$A a0 192.0.2.1/24 2001:db8:1::1/64" "$R r0 192.0.2.254/24 2001:db8:1::fe/64" "$R r1 198.51.100.254/24 2001:db8:2::fe/64" "$B b0 198.51.100.1/24 2001:db8:2::1/64"; do
  read -r net dev v4 v6 <<<"$pair"
  ip -n "$net" link set "$dev" up
  ip -n "$net" addr add "$v4" dev "$dev"
  ip -n "$net" -6 addr add "$v6" dev "$dev" nodad
done
ip -n "$A" route add 198.51.100.0/24 via 192.0.2.254
ip -n "$B" route add 192.0.2.0/24 via 198.51.100.254
ip -n "$A" -6 route add 2001:db8:2::/64 via 2001:db8:1::fe
ip -n "$B" -6 route add 2001:db8:1::/64 via 2001:db8:2::fe
ip netns exec "$R" sysctl -qw net.ipv4.ip_forward=1
ip netns exec "$R" sysctl -qw net.ipv6.conf.all.forwarding=1
ip netns exec "$R" iptables -A FORWARD -p udp --dport 9001 -j DROP
ip netns exec "$R" ip6tables -A FORWARD -p udp --dport 9001 -j DROP
ip netns exec "$R" python3 "$ROOT/live/bloodtrace-live" --binary "$BIN" --iface r0 --iface r1 --filter 'udp and (dst port 9000 or dst port 9001)' --window 10 --refresh .5 --duration 5 --json --analyze --allow-root >"$OUT/live.jsonl" 2>"$OUT/live.log" &
pid=$!
for i in {1..100}; do grep -q 'LIVE ready' "$OUT/live.log" && break; kill -0 "$pid"; sleep .05; done
grep -q 'LIVE ready' "$OUT/live.log" || { cat "$OUT/live.log"; exit 1; }
ip netns exec "$A" python3 - <<'PY'
import socket,time
for family,addr in [(socket.AF_INET,'198.51.100.1'),(socket.AF_INET6,'2001:db8:2::1')]:
    with socket.socket(family,socket.SOCK_DGRAM) as s:
        for i in range(6):
            s.sendto(f'live-{family}-{i}'.encode(),(addr,9001 if i==2 else 9000))
            time.sleep(.07)
        s.sendto(b'BPF-excluded',(addr,9002))
PY
wait "$pid"; pid=''
cat "$OUT/live.log"
ip netns exec "$R" iptables -L FORWARD -v -n -x >"$OUT/ipv4-firewall.txt"
ip netns exec "$R" ip6tables -L FORWARD -v -n -x >"$OUT/ipv6-firewall.txt"
python3 - "$OUT" <<'PY'
import pathlib,json,sys,re,os
p=pathlib.Path(sys.argv[1]); frames=[json.loads(l) for l in (p/'live.jsonl').read_text().splitlines()]
assert len(frames)>=2
r=frames[-1]; c=r['comparisons'][0]
if int(os.environ.get('SUDO_UID','0'))>0: assert r['effective_uid']==int(os.environ['SUDO_UID']),r
assert (c['left_packets'],c['right_packets'],c['unique_matches'],c['left_only'],c['ttl_changed'])==(12,10,10,2,10),r
assert c['ambiguous_keys']==c['left_skipped']==c['right_skipped']==0,r
assert {x['ip_version'] for x in c['change_examples']}=={4,6},r
assert r['analysis']['sampled']==22 and {x['ip_version'] for x in r['analysis']['packets']}=={4,6},r
assert all(x['transport']=='UDP' for x in r['analysis']['packets']),r
assert all(x['capacity_evictions_total']==0 and not x['capture_error'] and x['pcap_stats'] is not None and x['pcap_stats']['kernel_dropped']==0 for x in r['interfaces']),r
for name in ('ipv4','ipv6'):
    s=(p/f'{name}-firewall.txt').read_text()
    assert re.search(r'^\s*1\s+\d+\s+DROP\s+(?:udp|17)\b.*\bdpt:9001\b',s,re.M),s
print(json.dumps(r)); print('PASS real dual-stack isolated routing, BPF, 2 firewall drops, live correlation')
PY
exportdir=$(mktemp -d)
chown "${SUDO_UID:-0}:${SUDO_GID:-0}" "$exportdir"
ip netns exec "$R" python3 "$ROOT/live/bloodtrace-live" --binary "$BIN" --iface r0 --filter 'udp and dst port 9020' --window 5 --refresh .5 --duration 2 --json --analyze --display "udp port=9020" --export "$exportdir/monitor.pcap" --allow-root >"$OUT/monitor.jsonl" 2>"$OUT/monitor.log" &
pid=$!
for i in {1..100}; do grep -q 'LIVE ready' "$OUT/monitor.log" && break; kill -0 "$pid"; sleep .05; done
grep -q 'LIVE ready' "$OUT/monitor.log"
ip netns exec "$A" python3 - <<'PY'
import socket
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
    for i in range(3): s.sendto(bytes([i]),('198.51.100.1',9020))
PY
wait "$pid"; pid=''
test -f "$exportdir/monitor.pcap"
cp "$exportdir/monitor.pcap" "$OUT/monitor.pcap"; chmod 644 "$OUT/monitor.pcap"
rm -rf "$exportdir"
"$BIN" --inspect "$OUT/monitor.pcap" >"$OUT/monitor-inspected.json"
python3 - "$OUT/monitor.jsonl" <<'PY'
import json,sys
r=json.loads(open(sys.argv[1]).read().splitlines()[-1])
assert len(r['interfaces'])==1 and r['interfaces'][0]['observed_total']==3 and r['comparisons']==[],r
assert r['analysis']['sampled']==3 and len(r['analysis']['packets'])==3 and r['analysis']['flows'][0]['packets']==3,r
assert all(x['dport']==9020 for x in r['analysis']['packets']),r
import pathlib
assert len(json.loads(pathlib.Path(sys.argv[1]).with_name('monitor-inspected.json').read_text()))==3
print('PASS real single-interface monitor, display filter, flow stats and PCAP roundtrip')
PY
