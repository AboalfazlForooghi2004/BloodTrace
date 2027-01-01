"""Deterministic, synthetic Ethernet PCAPs; no network or privileges."""
import struct as s
from pathlib import Path
import ipaddress
F=Path(__file__).resolve().parents[1]/"fixtures"
F.mkdir(exist_ok=True)
def checksum(b):
    if len(b)%2: b+=b'\0'
    v=sum(s.unpack('!%dH'%(len(b)//2),b))
    while v>>16: v=(v&65535)+(v>>16)
    return (~v)&65535
def ip(src,dst,proto,payload,ttl=64,ident=1,frag=0x4000):
    h=s.pack('!BBHHHBBH4s4s',0x45,0,20+len(payload),ident,frag,ttl,proto,0,ipaddress.ip_address(src).packed,ipaddress.ip_address(dst).packed)
    return h[:10]+s.pack('!H',checksum(h))+h[12:]+payload
def eth(payload,vlan=None,mac=1):
    h=bytes([2,0,0,0,0,mac])+bytes([2,0,0,0,0,mac+1])
    return h+(s.pack('!HHH',0x8100,vlan,0x0800) if vlan is not None else b'\x08\x00')+payload
def udp(payload,src=55000,dst=443,csum=0):
    return s.pack('!HHHH',src,dst,8+len(payload),csum)+payload
def packet(i,ttl=64,vlan=None,mac=1,csum=0,frag=0x4000):
    return eth(ip('10.1.0.1','10.1.0.2',17,udp(b'BT-fixture-'+s.pack('!I',i),csum=csum),ttl,i%65536,frag),vlan,mac)
def tcp(i,ttl=64,csum=0):
    header=s.pack('!HHIIBBHHH',54321,443,i,0,0x50,0x18,65535,csum,0)
    segment=header+b'hello'
    pseudo=ipaddress.ip_address('10.1.0.1').packed+ipaddress.ip_address('10.1.0.2').packed+s.pack('!BBH',0,6,len(segment))
    segment=segment[:16]+s.pack('!H',checksum(pseudo+segment))+segment[18:]
    return eth(ip('10.1.0.1','10.1.0.2',6,segment,ttl))
def encap(inner,kind,vni):
    h=(b'\x08\0\0\0' if kind=='vxlan' else b'\x01\0\x65\x58')+vni.to_bytes(3,'big')+b'\0'
    if kind=='geneve': h+=b'\x01\x02\x01\x00'  # one 4-byte option header, zero data
    return eth(ip('192.0.2.1','192.0.2.2',17,udp(h+inner,dst=4789 if kind=='vxlan' else 6081)))
def pcap(name,frames,endian='<',nano=False,link=1):
    magic=0xa1b23c4d if nano else 0xa1b2c3d4
    with (F/name).open('wb') as f:
        f.write(s.pack(endian+'IHHIIII',magic,2,4,0,0,65535,link))
        for i,b in enumerate(frames):
            f.write(s.pack(endian+'IIII',1700000000,i,len(b),len(b)));f.write(b)
def ipv6(src,dst,proto,payload,hop=64):
    a,b=ipaddress.ip_address(src).packed,ipaddress.ip_address(dst).packed
    return s.pack('!IHBB16s16s',0x60000000,len(payload),proto,hop,a,b)+payload
def ethernet_type(payload,et):
    return bytes.fromhex('020000000001020000000002')+s.pack('!H',et)+payload
def ip6packet(i,hop=64,extension=False,fragment=False,tcp_mode=False):
    src,dst='2001:db8::1','2001:db8::2'
    a,b=ipaddress.ip_address(src).packed,ipaddress.ip_address(dst).packed
    if tcp_mode:
        proto=6
        seg=s.pack('!HHIIBBHHH',54321,443,i,0,0x50,0x18,65535,0,0)+b'v6'
        at=16
    else:
        proto=17
        seg=udp(b'BT-v6-'+s.pack('!I',i))
        at=6
    pseudo=a+b+s.pack('!I3xB',len(seg),proto)
    cs=checksum(pseudo+seg) or 65535
    seg=seg[:at]+s.pack('!H',cs)+seg[at+2:]
    nh=proto
    if extension:
        seg=bytes([proto,0,1,4,0,0,0,0])+seg
        nh=60
    if fragment:
        seg=bytes([nh,0,0,1,0,0,0,1])+seg
        nh=44
    return ethernet_type(ipv6(src,dst,nh,seg,hop),0x86dd)
def mpls(inner,labels,ttl=63,tc=0):
    stack=b''.join(s.pack('!I',(v<<12)|(tc<<9)|((i==len(labels)-1)<<8)|ttl) for i,v in enumerate(labels))
    return ethernet_type(stack+inner[14:],0x8847)
def generate():
    pcap('ipv6-source.pcap',[ip6packet(i) for i in range(1,7)])
    pcap('ipv6-router.pcap',[ip6packet(i,hop=63) for i in range(1,7)])
    pcap('ipv6-destination.pcap',[ip6packet(i,hop=62) for i in [1,2,4,5,6]])
    pcap('ipv6-options.pcap',[ip6packet(i,extension=True) for i in range(1,4)])
    pcap('ipv6-options-hop.pcap',[ip6packet(i,hop=63,extension=True) for i in range(1,4)])
    pcap('ipv6-fragment.pcap',[ip6packet(1,fragment=True)])
    pcap('ipv6-tcp.pcap',[ip6packet(1,tcp_mode=True)])
    pcap('ipv6-geneve.pcap',[encap(ip6packet(i),'geneve',200) for i in range(1,7)])
    pcap('mpls-push.pcap',[mpls(packet(i),[100,200]) for i in range(1,7)])
    pcap('mpls-swap.pcap',[mpls(packet(i),[101,200],ttl=62,tc=3) for i in range(1,7)])
    pcap('mpls-v6.pcap',[mpls(ip6packet(i),[300,2]) for i in range(1,7)])
    pcap('mpls-bad.pcap',[mpls(packet(1),[2]),ethernet_type(b'\x00'*64,0x8847),mpls(packet(1),list(range(100,117)))])
    pcap('source.pcap',[packet(i) for i in range(1,7)])
    pcap('router.pcap',[packet(i,ttl=63,mac=3) for i in range(1,7)],'>',True)
    pcap('destination.pcap',[packet(i,ttl=62,mac=5,vlan=12) for i in [1,2,4,5,6]],'<',True)
    pcap('vxlan.pcap',[encap(packet(i),'vxlan',100) for i in range(1,7)])
    pcap('geneve.pcap',[encap(packet(i),'geneve',200) for i in range(1,7)])
    pcap('duplicates.pcap',[packet(1),packet(1),packet(2)])
    pcap('duplicates-right.pcap',[packet(1),packet(2)])
    pcap('tcp-left.pcap',[tcp(1),tcp(2)])
    pcap('tcp-right.pcap',[tcp(1,63),tcp(2,63)])
    pcap('fragment.pcap',[packet(1,frag=0x2000)])
    pcap('link.pcap',[],link=101)
    pcap('unknown.pcap',[b'\0'*60])
    (F/'truncated.pcap').write_bytes((F/'source.pcap').read_bytes()[:-1])
if __name__=='__main__': generate()
