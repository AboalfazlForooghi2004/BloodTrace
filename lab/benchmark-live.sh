#!/usr/bin/env bash
# Moderate controlled offered load; no host routes or physical NICs.
set -euo pipefail
[[ $EUID == 0 ]] || { echo 'Run on a disposable Linux VM with sudo'; exit 2; }
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=$(realpath "${1:-$ROOT/bloodtrace}")
OUT=${BLOODTRACE_BENCH_OUT:-$(mktemp -d)}
mkdir -p "$OUT"
A=bb-a-$$; R=bb-r-$$; B=bb-b-$$; ns=(); pid=''
cleanup() {
  if [[ -n $pid ]]; then kill -TERM "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; fi
  for n in "${ns[@]}"; do ip netns del "$n" 2>/dev/null || :; done
  echo "Benchmark evidence: $OUT"
}
trap cleanup EXIT
for n in "$A" "$R" "$B"; do ip netns add "$n"; ns+=("$n"); ip -n "$n" link set lo up; done
ip link add a0 netns "$A" type veth peer name r0 netns "$R"
ip link add r1 netns "$R" type veth peer name b0 netns "$B"
for pair in "$A a0 192.0.2.1/24" "$R r0 192.0.2.254/24" "$R r1 198.51.100.254/24" "$B b0 198.51.100.1/24"; do
  read -r net dev addr <<<"$pair"; ip -n "$net" link set "$dev" up; ip -n "$net" addr add "$addr" dev "$dev"
done
ip -n "$A" route add 198.51.100.0/24 via 192.0.2.254
ip -n "$B" route add 192.0.2.0/24 via 198.51.100.254
ip netns exec "$R" sysctl -qw net.ipv4.ip_forward=1
# warm ARP on both segments without using the measured BPF port
ip netns exec "$A" python3 - <<'PY'
import socket,time
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.sendto(b'warm',('198.51.100.1',9011)); time.sleep(.3)
PY
for mode in immediate buffered buffered immediate inspector; do
  i=${i:-0}; i=$((i+1)); prefix="$OUT/$i-$mode"
  flags=(--buffer-mib 8); [[ $mode != immediate ]] || flags=(--buffer-mib 2 --immediate)
  [[ $mode != inspector ]] || flags+=(--analyze --sample-limit 512)
  ip netns exec "$R" python3 "$ROOT/live/bloodtrace-live" --binary "$BIN" --iface r0 --iface r1 --filter 'udp and dst port 9010' --window 10 --refresh .5 --duration 5 --json --allow-root "${flags[@]}" >"$prefix.jsonl" 2>"$prefix.log" &
  pid=$!
  for j in {1..100}; do grep -q 'LIVE ready' "$prefix.log" && break; kill -0 "$pid"; sleep .05; done
  grep -q 'LIVE ready' "$prefix.log"
  ip netns exec "$A" python3 - <<'PY' >"$prefix.sender.json"
import socket,time,json,struct
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
n=4000; rate=2000; start=time.monotonic()
for i in range(n):
    delay=start+i/rate-time.monotonic()
    if delay>0: time.sleep(delay)
    s.sendto(struct.pack('!I',i)+b'x'*64,('198.51.100.1',9010))
elapsed=time.monotonic()-start
print(json.dumps(dict(sent=n,elapsed=elapsed,offered_pps=n/elapsed)))
PY
  wait "$pid"; pid=''
done
python3 - "$OUT" <<'PY'
import pathlib,json,sys
p=pathlib.Path(sys.argv[1]); results=[]
for f in sorted(p.glob('*.jsonl')):
    sender=json.loads(f.with_suffix('.sender.json').read_text())
    frames=[json.loads(l) for l in f.read_text().splitlines()]
    r=frames[-1]; u=r['resource_usage']; elapsed=r['elapsed_seconds']; c=r['comparisons'][0]
    assert len(frames)>2 and sender['sent']==4000 and r['effective_uid']>=0
    assert all(x['pcap_stats'] is not None and not x['capture_error'] and x['observed_total']>0 for x in r['interfaces']),r
    assert c['unique_matches']>0 and c['unique_matches']<=sender['sent'],c
    results.append(dict(mode=f.stem.split('-',1)[1],sender=sender,
        observations=[x['observed_total'] for x in r['interfaces']],
        kernel_drops=[x['pcap_stats']['kernel_dropped'] for x in r['interfaces']],
        capacity_evictions=[x['capacity_evictions_total'] for x in r['interfaces']],
        matches=c['unique_matches'],cpu_percent_one_core=round(100*(u['self_cpu_seconds']+u['child_cpu_seconds'])/elapsed,2),
        self_peak_rss_kib=u['self_peak_rss_kib'],largest_child_peak_rss_kib=u['child_peak_rss_kib']))
assert len(results)==5
out=dict(scope='five sequential isolated IPv4 runs; 4000 UDP sends at target 2000/s; no physical-NIC or saturation claim; child RSS is largest child, not aggregate',results=results)
(p/'summary.json').write_text(json.dumps(out,indent=2))
print(json.dumps(out)); print('PASS benchmark produced CPU/RSS/PPS/loss measurements')
PY
