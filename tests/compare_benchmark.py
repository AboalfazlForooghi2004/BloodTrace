"""Parity-gated warm-cache CLI benchmark; pcap_diff must be built independently."""
import sys, argparse, hashlib, json, pathlib, platform, re, statistics, struct, subprocess, tempfile, time
from fixtures import packet
p=argparse.ArgumentParser()
p.add_argument("bloodtrace",type=pathlib.Path)
p.add_argument("pcap_diff",type=pathlib.Path)
p.add_argument("--packets",type=int,default=2000)
p.add_argument("--runs",type=int,default=10)
p.add_argument("--cohosh-diff",type=pathlib.Path)
a=p.parse_args()
n=a.packets
assert n>10 and a.runs>0
def run(cmd):
    start=time.perf_counter_ns()
    r=subprocess.run(cmd,capture_output=True,timeout=120)
    return r,(time.perf_counter_ns()-start)/1e6
def work(path,ids,ttl,mac):
    with path.open('wb') as f:
        f.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
        for i in ids:
            frame=packet(i,ttl=ttl,mac=mac)
            f.write(struct.pack('<IIII',1700000000+i//1000,(i%1000)*1000,len(frame),len(frame)))
            f.write(frame)
with tempfile.TemporaryDirectory() as tmp:
    left,right=[pathlib.Path(tmp)/k for k in ('left.pcap','right.pcap')]
    work(left,range(n),64,1); work(right,[i for i in range(n+1) if i!=7],63,3)
    base=[str(left),str(right)]
    cpp=[str(a.pcap_diff.resolve()),'--range-a=[14:]','--range-b=[14:]','--byte-mask=0000000001001111111111111100']
    cmds={'BloodTrace':[str(a.bloodtrace.resolve())]+base,
          'pcap_diff full':cpp+['--search-method=full','-v']+base,
          'pcap_diff timestamp':cpp+['--search-method=timestamp','-v']+base}
    if a.cohosh_diff:
        cmds['cohosh/pcapdiff']=[sys.executable,str(a.cohosh_diff.resolve())]+base
    def check(name):
        r,ms=run(cmds[name])
        if name=='BloodTrace':
            assert r.returncode==0,r.stderr
            d=json.loads(r.stdout); counts=[d[k] for k in ('unique_matches','left_only','right_only')]
            assert d['ttl_changed']==n-1 and d['ambiguous_keys']==0 and d['left_skipped']==d['right_skipped']==0
        elif name=='cohosh/pcapdiff':
            assert r.returncode==0,r.stderr
            m=re.search(r'dropped: (\d+), sent: (\d+)',r.stdout.decode())
            assert [int(m.group(1)),int(m.group(2))]==[1,n],r.stdout
            return ms
        else:
            assert r.returncode in (0,1), (r.returncode,r.stderr)
            out=(r.stdout+r.stderr).decode()
            counts=[int(re.search(k+r'\s*:\s*(\d+)',out).group(1)) for k in ('Matched','Removed','Added')]
        assert counts==[n-1,1,1],(name,counts,r.stderr)
        return ms
    times={k:[] for k in cmds}
    for name in cmds: check(name)
    for i in range(a.runs):
        keys=list(cmds)
        for name in keys[i%len(keys):]+keys[:i%len(keys)]: times[name].append(check(name))
    print(json.dumps({'workload':'synthetic IPv4 UDP, unique identities, changed Ethernet MAC/IP TTL, one missing and one extra, aligned timestamps', 'packets_per_capture':n,'bytes_per_capture':left.stat().st_size,'expected_counts':[n-1,1,1], 'iterations':a.runs,'platform':platform.platform(),'processor':next((l.split(':',1)[1].strip() for l in pathlib.Path('/proc/cpuinfo').read_text().splitlines() if l.startswith('model name')),platform.processor()),'commands':{k:[x if x not in base else pathlib.Path(x).name for x in v] for k,v in cmds.items()},'binaries_sha256':{str(b):hashlib.sha256(b.read_bytes()).hexdigest() for b in (a.bloodtrace,a.pcap_diff)},'results':{k:{'wall_ms':v,'median_ms':statistics.median(v),'min_ms':min(v),'max_ms':max(v)} for k,v in times.items()},'cohosh_script_sha256':hashlib.sha256(a.cohosh_diff.read_bytes()).hexdigest() if a.cohosh_diff else None,'scope':'warm cache, shared VM; process startup and output capture included; parity checked on every invocation; not general performance or equivalent functionality'},indent=2))
