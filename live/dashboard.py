"""Small keyboard-driven ANSI dashboard, no external dependencies."""
import collections
import os
import select
import shutil
import sys
import termios
import tty

def loss_ratio(stats):
    if stats is None or stats.get('received',0)<=0 or stats['kernel_dropped']>stats['received']:
        return None
    return 100*stats['kernel_dropped']/stats['received']

def spark(values,width=24):
    chars='._-~=+*#'
    values=list(values)[-width:]
    if not values: return ''
    peak=max(max(values),1)
    return ''.join(chars[min(len(chars)-1,int(v/peak*(len(chars)-1)))] for v in values)

def lines(report, history=None, detail=False, stage=0, paused=False):
    history=history or {}
    interfaces=report['interfaces']; comparisons=report['comparisons']
    total=sum(x['observed_total'] for x in interfaces)
    rate=sum(x['window_pps'] for x in interfaces)
    stats=[x['pcap_stats'] for x in interfaces]
    dropped=sum(s['kernel_dropped'] for s in stats if s is not None)
    unknown=any(s is None for s in stats)
    status='PAUSED (display only)' if paused else 'LIVE'
    out=[f"BLOODTRACE  0.4.0  [{status}]   {report['elapsed_seconds']:.1f}s  | Window {report['window_seconds']:g}s",
         f"{rate:,.1f} observations/s  | {total:,} captured  | Kernel drops: {dropped:,}{' + unknown' if unknown else ''}",
         f"Filter: {report.get('filter','')!r}  | Capture counters cumulative; gaps are not proof of loss",
         '', 'INTERFACES    WINDOW      TOTAL       PPS     KERNEL DROP   RATIO    HISTORY (relative)']
    for x in interfaces:
        s=x['pcap_stats']; r=loss_ratio(s)
        name=ascii(x['interface'])
        drop='unknown' if s is None else str(s['kernel_dropped'])
        ratio='n/a' if r is None else f'{r:.2f}%'
        out.append(f"{name:<13} {x['window_packets']:>7,} {x['observed_total']:>10,} {x['window_pps']:>9.1f} {drop:>13} {ratio:>8}  {spark(history.get(x['interface'],()))}")
        if x['capacity_evictions_total']: out.append(f"  WARNING: capacity evictions {x['capacity_evictions_total']:,}")
        if s is None: out.append('  WARNING: libpcap statistics unavailable')
        elif s['kernel_dropped'] or s['interface_dropped']: out.append(f"  WARNING: capture drops on {name}; correlation confidence reduced")
        if x['capture_error']: out.append(f"  ERROR: {ascii(x['capture_error'])}")
    out+=['','PACKET CORRELATION']
    if not comparisons:
        out.append('MONITOR mode: one interface; correlation requires two observation points.')
    elif detail:
        stage=stage%len(comparisons); r=comparisons[stage]
        out.append(f"Stage {stage+1}/{len(comparisons)}  {ascii(interfaces[stage]['interface'])} -> {ascii(interfaces[stage+1]['interface'])}")
        out.append(f"Matches {r['unique_matches']:,} | left-only {r['left_only']:,} | right-only {r['right_only']:,} | ambiguous {r['ambiguous_keys']:,}")
        out.append(f"TTL/Hop {r['ttl_changed']} | VLAN {r['vlan_changed']} | tunnel {r['tunnel_changed']} | MPLS {r['mpls_changed']} | label TTL {r['mpls_ttl_changed']} | TC {r['mpls_tc_changed']}")
        for c in r['change_examples'][:5]:
            out.append(f"#{c['left_packet']} -> #{c['right_packet']} IPv{c['ip_version']} TTL {c['left_ttl']}->{c['right_ttl']} VLAN {c['left_vlan']}->{c['right_vlan']}")
            if c['left_mpls_labels'] or c['right_mpls_labels']:
                out.append(f"  MPLS {c['left_mpls_labels']} -> {c['right_mpls_labels']} TTL {c['left_mpls_ttls']}->{c['right_mpls_ttls']} TC {c['left_mpls_tc']}->{c['right_mpls_tc']}")
            if c['left_tunnel']!='none' or c['right_tunnel']!='none':
                out.append(f"  Tunnel {c['left_tunnel']}:{c['left_vni']} -> {c['right_tunnel']}:{c['right_vni']}")
    else:
        for i,r in enumerate(comparisons):
            out.append(f"{i+1}  {ascii(interfaces[i]['interface'])} -> {ascii(interfaces[i+1]['interface'])} | matched {r['unique_matches']:,} | left-only {r['left_only']:,} | right-only {r['right_only']:,}")
            out.append(f"   Ambiguous {r['ambiguous_keys']}  Skipped {r['left_skipped']}/{r['right_skipped']}  TTL {r['ttl_changed']}  VLAN {r['vlan_changed']}  Tunnel {r['tunnel_changed']}  MPLS {r['mpls_changed']}")
            if not r['unique_matches'] and r['left_packets'] and r['right_packets']:
                out.append('   WARNING: no unique shared packets; verify points lie on the same path.')
    return out

class Dashboard:
    def __init__(self):
        self.enabled=sys.stdin.isatty() and sys.stdout.isatty() and os.environ.get('TERM') not in (None,'dumb')
        self.saved=None; self.history=collections.defaultdict(lambda:collections.deque(maxlen=48))
        self.detail=False; self.stage=0; self.paused=False; self.last=None
    def __enter__(self):
        if self.enabled:
            self.saved=termios.tcgetattr(sys.stdin.fileno())
            try:
                tty.setcbreak(sys.stdin.fileno())
                sys.stdout.write('\x1b[?1049h\x1b[?25l'); sys.stdout.flush()
            except BaseException:
                termios.tcsetattr(sys.stdin.fileno(),termios.TCSADRAIN,self.saved); raise
        return self
    def __exit__(self,*exc):
        if self.saved is not None:
            termios.tcsetattr(sys.stdin.fileno(),termios.TCSADRAIN,self.saved)
            sys.stdout.write('\x1b[?25h\x1b[?1049l'); sys.stdout.flush()
    def draw(self, report, force=False):
        self.last=report
        if not force:
            for x in report['interfaces']: self.history[x['interface']].append(x['window_pps'])
        if self.paused and not force: return
        content=lines(report,self.history,self.detail,self.stage,self.paused)
        if not self.enabled:
            print('\n'.join(content),flush=True); return
        width,height=shutil.get_terminal_size((100,28)); width=max(1,width-1); height=max(2,height)
        clipped=content[:height-2]
        if len(content)>len(clipped) and clipped: clipped[-1]='... resize terminal or switch view ...'
        colored=[]
        for i,line in enumerate(clipped):
            color='\x1b[91;1m' if i==0 else '\x1b[93m' if 'WARNING' in line or 'ERROR' in line else '\x1b[96;1m' if line.startswith(('INTERFACES','PACKET CORRELATION')) else '\x1b[0m'
            colored.append(color+line[:width]+'\x1b[0m')
        footer='[i] Overview  [d] Details  [n/b] Stage  [p] Pause display  [q] Quit'
        sys.stdout.write('\x1b[H\x1b[2J'+'\n'.join(colored)+'\n\x1b[90m'+footer[:width]+'\x1b[0m'); sys.stdout.flush()
    def wait(self, stop, seconds):
        import time
        until=time.monotonic()+seconds
        while not stop.is_set() and time.monotonic()<until:
            remaining=max(0,until-time.monotonic())
            if not self.enabled: stop.wait(remaining); return
            ready,_,_=select.select([sys.stdin],[],[],min(.1,remaining))
            if not ready: continue
            for key in os.read(sys.stdin.fileno(),32).decode(errors='ignore').lower():
                if key=='q': stop.set(); return
                if key=='p': self.paused=not self.paused
                elif key=='d': self.detail=True
                elif key=='i': self.detail=False
                elif key=='n': self.stage+=1; self.detail=True
                elif key=='b': self.stage-=1; self.detail=True
                else: continue
                if self.last is not None: self.draw(self.last,force=True)
