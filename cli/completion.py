"""Context-aware completion; candidates are plain text, never shell code."""
import os
from pathlib import Path
COMMANDS='live inspect flows protocols talkers compare interfaces doctor profile completion --help --version'.split()
LIVE='live inspect flows protocols talkers'.split()
OPTIONS='-f --filter -w --window -r --refresh -p --profile --json --duration --buffer-mib --immediate --allow-root --view --display --sample-limit --export --analyze --help'.split()
def files(prefix, all_files=False):
    parent, name=os.path.split(prefix)
    try:
        for p in sorted(Path(parent or '.').iterdir()):
            if p.name.startswith(name) and (p.is_dir() or all_files or p.suffix.lower() in ('.pcap','.cap')):
                yield (parent+'/' if parent else '')+p.name+('/' if p.is_dir() else '')
    except OSError: pass
def profiles():
    try: return [p.stem for p in Path.home().joinpath('.bloodtrace-profiles').glob('*.json') if p.is_file() and not p.is_symlink()]
    except OSError: return []
def complete(words, current):
    names=sorted(p.name for p in Path('/sys/class/net').glob('*'))
    previous=words[-1] if words else ''
    cmd=words[0] if words else ''
    equal=''
    if current.startswith('--') and '=' in current:
        previous,current=current.split('=',1); equal=previous+'='
    if previous in ('-p','--profile') or (cmd=='profile' and len(words)==2 and previous=='show'):
        candidates=profiles()
    elif previous in ('--pcap','--export'): candidates=files(current,previous=='--export')
    elif previous=='--view': candidates='auto overview packets flows protocols talkers'.split()
    elif previous in ('-f','--filter'): candidates=['tcp','udp','icmp','icmp6','arp','ip','ip6','port 53','tcp or udp','vlan','mpls']
    elif previous=='--display': candidates='tcp udp icmp icmpv6 arp ipv4 ipv6 vlan mpls vxlan geneve protocol= src= dst= port= iface= status= hint='.split()
    elif previous in ('-w','--window','-r','--refresh','--duration','--buffer-mib','--sample-limit'): candidates=[]
    elif not words: candidates=COMMANDS+list(files(current))
    elif cmd in LIVE:
        candidates=(OPTIONS+(['--pcap'] if cmd=='inspect' else [])) if current.startswith('-') else [n for n in names if n not in words]+(['--help'] if not current else [])
    elif cmd=='compare': candidates=['--table','--tui','--help'] if current.startswith('-') else files(current)
    elif cmd=='profile':
        if len(words)==1: candidates=['save','show','list']
        elif words[1]=='save' and len(words)>2: candidates=['-f','--filter','-w','--window','-r','--refresh'] if current.startswith('-') else [n for n in names if n not in words]
        else: candidates=[]
    elif cmd=='completion': candidates=['bash','zsh','fish']
    elif cmd=='interfaces': candidates=['--json','--help']
    elif cmd=='doctor': candidates=['--help']
    else: candidates=files(current)
    return [equal+x for x in candidates if x.startswith(current) and not any(ord(c)<32 or ord(c)==127 for c in x)]
