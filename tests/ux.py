import importlib.machinery,importlib.util,os,pathlib,pty,subprocess,sys,time,termios,select,json
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'live'))
from dashboard import Dashboard,lines,loss_ratio,spark
r=dict(window_seconds=10,elapsed_seconds=74.8,interfaces=[
    dict(interface='lo',window_packets=123,observed_total=988,window_pps=12.3,pcap_stats=dict(received=988,kernel_dropped=0,interface_dropped=0),capacity_evictions_total=0,capture_error=None),
    dict(interface='wlp3s0',window_packets=1148,observed_total=8421,window_pps=114.8,pcap_stats=dict(received=8434,kernel_dropped=13,interface_dropped=0),capacity_evictions_total=0,capture_error=None)],
    comparisons=[dict(unique_matches=0,left_only=123,right_only=1148,ambiguous_keys=0,left_skipped=0,right_skipped=0,ttl_changed=0,vlan_changed=0,tunnel_changed=0,mpls_changed=0,left_packets=123,right_packets=1148)])
s='\n'.join(lines(r))
assert '127.1 observations/s' in s and '13' in s and 'no unique shared packets' in s and 'confidence reduced' in s
assert loss_ratio(None) is None and loss_ratio(dict(received=0,kernel_dropped=1)) is None
assert abs(loss_ratio(dict(received=8434,kernel_dropped=13))-.154)<.001
assert spark([0,1,2])
r['interfaces']=r['interfaces'][:1];r['comparisons']=[]
assert 'MONITOR mode' in '\n'.join(lines(r))
cli=ROOT/'cli/bloodtrace'
assert subprocess.check_output([cli,'--version'],text=True).strip()=='BloodTrace 0.5.0'
assert isinstance(json.loads(subprocess.check_output([cli,'interfaces','--json'],text=True)),list)
bad=subprocess.run([cli,'live','nonexistent-bloodtrace-device'],capture_output=True,text=True)
assert bad.returncode==2 and 'unknown interface' in bad.stderr
print('PASS dashboard warnings, rates, single-interface, unified CLI')
# Actual PTY exercise with synthetic report (no raw capture privileges required).
master,slave=pty.openpty()
code="import sys,threading;sys.path.insert(0,"+repr(str(ROOT/'live'))+");from dashboard import Dashboard; import json; r=json.loads("+repr(json.dumps(r))+"); stop=threading.Event();\nwith Dashboard() as d: d.draw(r);d.wait(stop,5);assert stop.is_set()"
env=dict(os.environ,TERM='xterm')
p=subprocess.Popen([sys.executable,'-c',code],stdin=slave,stdout=slave,stderr=slave,env=env)
before=termios.tcgetattr(slave)
data=b''; deadline=time.monotonic()+3
while b'BLOODTRACE' not in data and time.monotonic()<deadline:
    if select.select([master],[],[],.1)[0]: data+=os.read(master,4096)
assert b'BLOODTRACE' in data,data
os.write(master,b'pdinq')
assert p.wait(timeout=4)==0
# TTY mode restored; capture final alternate-screen restore sequence.
while select.select([master],[],[],.1)[0]:
    try: data+=os.read(master,4096)
    except OSError: break
    if b'\x1b[?1049l' in data: break
assert b'\x1b[?1049l' in data
os.close(master);os.close(slave)
print('PASS real PTY keyboard shortcuts and screen restore')
import tempfile,types
loader=importlib.machinery.SourceFileLoader('cli',str(cli)); spec=importlib.util.spec_from_loader(loader.name,loader)
mod=importlib.util.module_from_spec(spec); loader.exec_module(mod)
with tempfile.TemporaryDirectory() as name:
    mod.profile_dir=lambda:(pathlib.Path(name),os.getuid())
    a=types.SimpleNamespace(name='test',interfaces=['lo'],filter='udp',window=10,refresh=1)
    mod.save_profile(a); assert mod.get_profile('test')['interfaces']==['lo']
    try: mod.save_profile(a)
    except FileExistsError: pass
    else: raise AssertionError('profile clobbered')
    (pathlib.Path(name)/'malicious.json').symlink_to('/etc/passwd')
    try: mod.get_profile('malicious')
    except OSError: pass
    else: raise AssertionError('symlink followed')
print('PASS profile round-trip, no overwrite, no symlink follow')

# Packet inspector PTY: enter a decoded header, switch flows/protocols/top talkers,
# then enter an exact display filter and restore the terminal.
packet=dict(number=1,interface='lo',sec=1,fraction=2,nano=False,captured=42,wire=42,
    layers=['Ethernet','IPv4','UDP'],status='ok',ethertype=2048,src_mac='aa',dst_mac='bb',
    src='192.0.2.1',dst='192.0.2.2',ip_version=4,ip_protocol=17,ttl=64,
    transport='UDP',sport=12345,dport=53,has_ports=True,app_hint='DNS (port hint)',
    vlans=[],mpls_labels=[],tunnel='',dns_header=False)
from analysis_v05 import aggregate
r['analysis']=aggregate([packet],1);r['analysis']['packets']=[packet]
from dashboard import packet_lines
assert 'DNS (port hint)' in '\n'.join(packet_lines(r,'packets','udp'))
assert 'No matching' in '\n'.join(packet_lines(r,'packets','tcp'))
assert 'Transport UDP | ports 12345 -> 53' in '\n'.join(packet_lines(r,'header','',selected=packet))
master,slave=pty.openpty()
import fcntl,struct
fcntl.ioctl(slave,termios.TIOCSWINSZ,struct.pack('HHHH',35,130,0,0))
code="import sys,threading,json;sys.path.insert(0,"+repr(str(ROOT/'live'))+");from dashboard import Dashboard;r=json.loads("+repr(json.dumps(r))+");stop=threading.Event();\nwith Dashboard('packets') as d: d.draw(r);d.wait(stop,8);assert stop.is_set()"
p=subprocess.Popen([sys.executable,'-c',code],stdin=slave,stdout=slave,stderr=slave,env=env)
data=b''
def expect(token):
    global data
    deadline=time.monotonic()+2
    while token not in data and time.monotonic()<deadline:
        if select.select([master],[],[],.1)[0]: data+=os.read(master,8192)
    assert token in data,(token,data)
expect(b'PACKETS'); os.write(master,b'\r'); expect(b'Transport UDP'); os.write(master,b'2'); expect(b'TOP DIRECTIONAL')
os.write(master,b'3'); expect(b'PROTOCOL'); os.write(master,b'4'); expect(b'TOP SOURCES')
os.write(master,b'/tcp\r'); expect(b'No matching sample'); os.write(master,b'q')
assert p.wait(timeout=3)==0
os.close(master);os.close(slave)
print('PASS inspector PTY: packet header, flows, protocols, talkers, display filter')
