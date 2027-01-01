"""Replay fixture PCAP records into the actual rolling capture adapter and native Blood core."""
import importlib.machinery, importlib.util, json, pathlib, struct, sys, tempfile, time, statistics
from fixtures import generate,F,packet
ROOT=pathlib.Path(__file__).resolve().parents[1]
loader=importlib.machinery.SourceFileLoader('live',str(ROOT/'live/bloodtrace-live'))
spec=importlib.util.spec_from_loader(loader.name,loader); live=importlib.util.module_from_spec(spec); loader.exec_module(live)
BIN=pathlib.Path(sys.argv[1] if len(sys.argv)>1 else ROOT/'bloodtrace').resolve()
def records(path):
    b=path.read_bytes(); endian='<' if b[:4] in (b'\xd4\xc3\xb2\xa1',b'\x4d\x3c\xb2\xa1') else '>'
    pos=24
    while pos<len(b):
        sec,us,n,wire=struct.unpack_from(endian+'IIII',b,pos); pos+=16
        assert pos+n<=len(b)
        yield struct.pack('<IIII',sec,0,n,wire)+b[pos:pos+n];pos+=n
def window(name, rows, stamp, cap=20000, bytecap=4*1024*1024):
    w=live.Window(name,5,cap,bytecap)
    for r in rows: w.append(stamp,r)
    return w
def run(paths,expected):
    now=time.monotonic()
    ws=[window(p,list(records(F/p)),now) for p in paths]
    with tempfile.TemporaryDirectory() as d:
        meta,reports=live.correlate(BIN,ws,now,d,5)
    assert len(reports)==len(expected)
    for report,exp in zip(reports,expected):
        for k,v in exp.items(): assert report[k]==v,(paths,k,report[k],v)
    assert all(m['capacity_evictions_total']==0 and m['pcap_stats'] is None for m in meta)
    print('PASS rolling window',paths)
generate()
run(['source.pcap','router.pcap','destination.pcap'],[dict(unique_matches=6,ttl_changed=6),dict(unique_matches=5,left_only=1,vlan_changed=5)])
run(['ipv6-source.pcap','ipv6-router.pcap','ipv6-destination.pcap'],[dict(unique_matches=6,ttl_changed=6),dict(unique_matches=5,left_only=1)])
run(['source.pcap','mpls-push.pcap','mpls-swap.pcap'],[dict(unique_matches=6,mpls_changed=6),dict(unique_matches=6,mpls_changed=6,mpls_tc_changed=6)])
for p in ('vxlan.pcap','geneve.pcap'):
    run(['source.pcap',p],[dict(unique_matches=6,tunnel_changed=6)])
run(['duplicates.pcap','duplicates-right.pcap'],[dict(unique_matches=1,ambiguous_keys=1)])
row=next(records(F/'source.pcap')); now=time.monotonic()
w=window('test',[row]*20,now,cap=3); assert w.total==20 and len(w.rows)==3 and w.evicted==17
w.snapshot(now+6); assert not w.rows and w.expired==3
w=window('bytes',[row]*4,now,bytecap=len(row)*2); assert w.bytes==len(row)*2 and w.evicted==2
w=window('oversize',[row],now,bytecap=1); assert not w.rows and w.evicted==1
print('PASS expiry, count/byte limits, oversized record')
# Empty windows also run through the Blood core.
now=time.monotonic()
with tempfile.TemporaryDirectory() as d:
    m,r=live.correlate(BIN,[window('a',[],now),window('b',[],now)],now,d,5)
assert r[0]['left_packets']==r[0]['right_packets']==r[0]['unique_matches']==0
print('PASS empty window')
# Same measured workload each run, includes writes+native binary+JSON.
now=time.monotonic()
data=list(records(F/'source.pcap'))*1000
ws=[window('a',data,now),window('b',data,now)]
with tempfile.TemporaryDirectory() as d:
    times=[]
    for _ in range(10):
        # Maintain same captured data; runtime here is deliberately less than 5s.
        t=time.monotonic(); m,r=live.correlate(BIN,ws,t,d,5); times.append((time.monotonic()-t)*1000)
        assert r[0]['left_packets']==6000 and r[0]['ambiguous_keys']==6
    print(json.dumps(dict(workload='2 x 6000 repeated synthetic records, 6 ambiguous keys',runs=10,wall_ms=times,median_ms=statistics.median(times),max_ms=max(times),scope='snapshot write, Blood process and JSON; no live throughput claim')))

# Unique-key workload with distinct payloads; changed TTL; separate measurements.
now=time.monotonic()
def make_records(ttl):
    for i in range(6000):
        b=packet(i,ttl=ttl)
        yield struct.pack('<IIII',1700000000,i,len(b),len(b))+b
ws=[window('a',make_records(64),now),window('b',make_records(63),now)]
with tempfile.TemporaryDirectory() as d:
    times=[]
    for _ in range(10):
        t=time.monotonic(); m,r=live.correlate(BIN,ws,t,d,5); times.append((time.monotonic()-t)*1000)
        assert r[0]['unique_matches']==6000 and r[0]['ttl_changed']==6000
    for x in m: x['window_pps']=1200
    rendered=live.render(dict(window_seconds=5,elapsed_seconds=5,sequence=1,interfaces=m,comparisons=r))
    assert 'matches=6000' in rendered and 'TTL 64->63' in rendered
    print('PASS live TUI text rendering')
    print(json.dumps(dict(workload='2 x 6000 unique synthetic records, modified TTL',runs=10,wall_ms=times,median_ms=statistics.median(times),max_ms=max(times),scope='snapshot write, Blood process and JSON; no live throughput claim')))
