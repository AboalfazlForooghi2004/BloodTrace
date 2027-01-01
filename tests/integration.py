import json, subprocess, tempfile, sys, pathlib, struct
from fixtures import generate, F, pcap, packet
BIN=pathlib.Path(sys.argv[1] if len(sys.argv)>1 else './bloodtrace').resolve()
generate()
def run(*files):
    p=subprocess.run([str(BIN),*(str(F/f) for f in files)],capture_output=True,text=True,timeout=15)
    assert p.returncode==0,(files,p.stderr)
    return json.loads(p.stdout)
def expect(name,files,**expected):
    r=run(*files)
    for k,v in expected.items(): assert r[k]==v,(name,k,r[k],v)
    print('PASS',name)
    return r
expect('routing and changed MAC/TTL, big-endian ns',('source.pcap','router.pcap'),unique_matches=6,ttl_changed=6,left_only=0,right_only=0)
expect('one missing packet and inserted VLAN, little-endian ns',('router.pcap','destination.pcap'),unique_matches=5,left_only=1,missing_left_packet_numbers=[3],vlan_changed=5)
r=expect('VXLAN inner-packet identity',('source.pcap','vxlan.pcap'),unique_matches=6,tunnel_changed=6)
assert all(x['right_vni']==100 for x in r['change_examples'])
r=expect('GENEVE with option header',('source.pcap','geneve.pcap'),unique_matches=6,tunnel_changed=6)
assert all(x['right_vni']==200 for x in r['change_examples'])
expect('duplicates are ambiguous, not falsely matched',('duplicates.pcap','duplicates-right.pcap'),unique_matches=1,ambiguous_keys=1,left_only=0)
expect('TCP transport',('tcp-left.pcap','tcp-right.pcap'),unique_matches=2,ttl_changed=2)
expect('fragment not correlated',('fragment.pcap','fragment.pcap'),left_skipped=1,right_skipped=1,unique_matches=0)
expect('unsupported Ethernet payload skipped',('unknown.pcap','unknown.pcap'),left_skipped=1,right_skipped=1)
r=run('source.pcap','router.pcap','destination.pcap')
assert len(r)==2 and r[0]['left_only']==0 and r[1]['missing_left_packet_numbers']==[3]
print('PASS ordered three-point correlation')
expect('reverse comparison reports right-only',('destination.pcap','router.pcap'),right_only=1,left_only=0)
for name in ['truncated.pcap','link.pcap']:
    p=subprocess.run([str(BIN),str(F/'source.pcap'),str(F/name)],capture_output=True,text=True,timeout=15)
    assert p.returncode!=0 and not p.stdout,(name,p)
    print('PASS rejects',name)
# Exercise malformed frame and record lengths without allowing crashes or hangs.
buf=(F/'source.pcap').read_bytes()
with tempfile.TemporaryDirectory() as tmp:
    path=pathlib.Path(tmp)/'cut.pcap'
    for n in range(len(buf)):
        path.write_bytes(buf[:n])
        p=subprocess.run([str(BIN),str(path),str(path)],capture_output=True,timeout=5)
        assert p.returncode in (0,1),(n,p.returncode,p.stderr)
        if p.returncode==0: json.loads(p.stdout)
    print(f'PASS all {len(buf)} truncated-prefix inputs (no signals)')
r=expect('IPv6 Hop Limit',('ipv6-source.pcap','ipv6-router.pcap'),unique_matches=6,ttl_changed=6)
assert all(x['ip_version']==6 for x in r['change_examples'])
expect('IPv6 gap',('ipv6-router.pcap','ipv6-destination.pcap'),unique_matches=5,left_only=1,missing_left_packet_numbers=[3])
expect('IPv6 destination options',('ipv6-options.pcap','ipv6-options-hop.pcap'),unique_matches=3,ttl_changed=3)
expect('IPv6 fragmented input skipped',('ipv6-fragment.pcap','ipv6-fragment.pcap'),unique_matches=0,left_skipped=1,right_skipped=1)
expect('IPv6 TCP',('ipv6-tcp.pcap','ipv6-tcp.pcap'),unique_matches=1)
expect('IPv6 GENEVE inner packet',('ipv6-source.pcap','ipv6-geneve.pcap'),unique_matches=6,tunnel_changed=6)
r=expect('MPLS label push',('source.pcap','mpls-push.pcap'),unique_matches=6,mpls_changed=6)
assert r['change_examples'][0]['right_mpls_labels']==[100,200]
r=expect('MPLS label swap and TTL/TC',('mpls-push.pcap','mpls-swap.pcap'),unique_matches=6,mpls_changed=6,mpls_ttl_changed=6,mpls_tc_changed=6)
assert r['change_examples'][0]['right_mpls_labels']==[101,200]
assert r['change_examples'][0]['right_mpls_ttls']==[62,62]
assert r['change_examples'][0]['right_mpls_tc']==[3,3]
expect('MPLS pop',('mpls-swap.pcap','source.pcap'),unique_matches=6,mpls_changed=6)
expect('MPLS IPv6 explicit-null',('ipv6-source.pcap','mpls-v6.pcap'),unique_matches=6,mpls_changed=6)
expect('MPLS malformed and excessive labels',('mpls-bad.pcap','mpls-bad.pcap'),unique_matches=0,left_skipped=3,right_skipped=3)
expect('IPv4 and IPv6 key namespaces distinct',('source.pcap','ipv6-source.pcap'),unique_matches=0,left_only=6,right_only=6)
p=subprocess.run([str(BIN),'--table',str(F/'source.pcap'),str(F/'router.pcap'),str(F/'destination.pcap')],capture_output=True,text=True,check=True)
assert 'Stage 2/2' in p.stdout and 'Left-only packet numbers: [3]' in p.stdout and 'untagged' in p.stdout
print('PASS noninteractive table')
# A real terminal verifies navigation without altering raw terminal modes.
import pty,os,select,time
master,slave=pty.openpty()
proc=subprocess.Popen([str(BIN),'--tui',str(F/'source.pcap'),str(F/'router.pcap'),str(F/'destination.pcap')],stdin=slave,stdout=slave,stderr=slave)
os.close(slave)
def wait_text(needle):
    buf=b''
    deadline=time.monotonic()+5
    while time.monotonic()<deadline:
        if select.select([master],[],[],.1)[0]:
            try: buf+=os.read(master,65536)
            except OSError: break
            if needle in buf and b'> ' in buf: return buf
    raise AssertionError((needle,buf))
try:
    wait_text(b'Stage 1/2')
    os.write(master,b'd\n'); wait_text(b'examples 5-6')
    os.write(master,b'n\n'); wait_text(b'Left-only packet numbers: [3]')
    os.write(master,b'p\n'); wait_text(b'Stage 1/2')
    os.write(master,b'q\n')
    assert proc.wait(timeout=5)==0
finally:
    if proc.poll() is None: proc.kill();proc.wait()
    os.close(master)
print('PASS TUI PTY navigation/detail pagination/quit')
print('ALL integration groups passed')
