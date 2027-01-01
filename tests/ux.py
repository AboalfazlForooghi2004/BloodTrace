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
assert subprocess.check_output([cli,'--version'],text=True).strip()=='BloodTrace 0.4.0'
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
