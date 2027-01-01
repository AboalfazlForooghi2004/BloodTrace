"""Exploratory end-to-end wall-clock measurement, not a comparison."""
import pathlib,sys,tempfile,time,subprocess,json,statistics,platform,hashlib
from fixtures import packet
import struct
bin=pathlib.Path(sys.argv[1] if len(sys.argv)>1 else './bloodtrace').resolve()
n=50000
with tempfile.TemporaryDirectory() as tmp:
    a,b=[pathlib.Path(tmp)/x for x in ('a.pcap','b.pcap')]
    for path,ttl in ((a,64),(b,63)):
        with path.open('wb') as f:
            f.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
            for i in range(n):
                frame=packet(i,ttl=ttl)
                f.write(struct.pack('<IIII',1700000000,i,len(frame),len(frame))); f.write(frame)
    def call():
        t=time.perf_counter_ns()
        p=subprocess.run([str(bin),str(a),str(b)],capture_output=True,check=True)
        elapsed=(time.perf_counter_ns()-t)/1e6
        r=json.loads(p.stdout)
        assert r['unique_matches']==n and r['ttl_changed']==n and r['left_only']==0 and r['ambiguous_keys']==0
        return elapsed
    call()
    times=[call() for _ in range(10)]
    print(json.dumps(dict(workload='two synthetic Ethernet IPv4/UDP captures, 50k packets each',packets_per_capture=n,bytes_per_capture=a.stat().st_size,iterations=10,wall_ms=times,median_ms=statistics.median(times),min_ms=min(times),max_ms=max(times),python=platform.python_version(),platform=platform.platform(),binary_sha256=hashlib.sha256(bin.read_bytes()).hexdigest(),scope='warm cache, shared VM, process startup and JSON included, parity asserted; no competitor measured'),indent=2))
