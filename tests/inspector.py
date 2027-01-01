import json,sys,subprocess,tempfile,struct,pathlib,os
from fixtures import *
binary=str(pathlib.Path(sys.argv[1]).resolve())
def read(p):
    return json.loads(subprocess.check_output([binary,'--inspect',str(p)],text=True))
generate()
for name,transport in [('source','UDP'),('tcp-left','TCP'),('ipv6-tcp','TCP'),('ipv6-options','UDP'),('mpls-v6','UDP'),('vxlan','UDP'),('geneve','UDP')]:
    r=read(F/(name+'.pcap'))[0]
    assert r['transport']==transport and r['has_ports'] and r['status']=='ok', (name,r)
assert read(F/'mpls-push.pcap')[0]['mpls_labels']==[100,200]
assert read(F/'destination.pcap')[0]['vlans']==[12]
assert read(F/'geneve.pcap')[0]['vni']==200
assert read(F/'vxlan.pcap')[0]['vni']==100
assert read(F/'ipv6-source.pcap')[0]['ip_version']==6
assert 'fragment' in read(F/'ipv6-fragment.pcap')[0]['status']
assert read(F/'unknown.pcap')[0]['status']=='unknown EtherType'
with tempfile.TemporaryDirectory() as tmp:
    path=pathlib.Path(tmp)/'test.pcap'
    def write(frames):
        path.write_bytes(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1)+b''.join(struct.pack('<IIII',0,i,len(x),len(x))+x for i,x in enumerate(frames)))
    dns=eth(ip('10.0.0.1','10.0.0.2',17,udp(struct.pack('!6H',123,0x100,1,0,0,0),dst=53)))
    arp=ethernet_type(struct.pack('!HHBBH6s4s6s4s',1,2048,6,4,1,b'abcdef',bytes([10,0,0,1]),b'ghijkl',bytes([10,0,0,2])),0x806)
    icmp=eth(ip('10.0.0.1','10.0.0.2',1,b'\x08\x00\x00\x00'))
    lldp=ethernet_type(b'\0\0',0x88cc)
    write([dns,arp,icmp,lldp])
    r=read(path); assert r[0]['dns_header'] and r[0]['dns_id']==123 and r[0]['dns_questions']==1,r
    assert [x['transport'] for x in r[1:]]==['ARP','ICMP','LLDP'],r
    frames=[dns,arp,icmp,tcp(1),ip6packet(1,extension=True),encap(packet(1),'geneve',200),mpls(packet(1),[100,200])]
    prefixes=[x[:i] for x in frames for i in range(len(x))]
    write(prefixes); r=read(path); assert len(r)==len(prefixes) and all(x['status']!='ok' for x in r if x['captured']<14)
    for bad in [b'\0'*23,(F/'source.pcap').read_bytes()[:-1]]:
        path.write_bytes(bad); assert subprocess.run([binary,'--inspect',str(path)],capture_output=True).returncode!=0
    write([b'']*4097); assert subprocess.run([binary,'--inspect',str(path)],capture_output=True).returncode!=0
print('PASS native Blood inspector: protocols, encapsulations, truncated prefixes, corrupt PCAP, row bound')
sys.path.insert(0,str(F.parent/'live'))
from analysis_v05 import aggregate,filter_packets,export_window
r=read(F/'source.pcap')
for x in r: x['interface']='lo'
assert len(filter_packets(r,'udp port=443 src=10.1.0.1'))==6
assert filter_packets(r,'tcp')==[]
assert aggregate(r,6)['flows'][0]['packets']==6
with tempfile.TemporaryDirectory() as tmp:
    p=pathlib.Path(tmp)/'private.pcap'; export_window(p,[],(F/'source.pcap').read_bytes()[:24])
    assert p.stat().st_mode&0o777==0o600 and read(p)==[]
    try: export_window(p,[],b'')
    except FileExistsError: pass
    else: raise AssertionError('overwrite')
print('PASS display filters, flow aggregation, private exclusive export')
