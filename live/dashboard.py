"""Small keyboard-driven ANSI dashboard, no external dependencies."""
import collections
import os
import select
import shutil
import sys
import termios
import tty
from analysis_v05 import filter_packets, parse_display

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
    out=[f"BLOODTRACE  0.5.0  [{status}]   {report['elapsed_seconds']:.1f}s  | Window {report['window_seconds']:g}s",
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

def endpoint(addr,port):
    return f'[{addr}]:{port}' if port is not None and ':' in addr else f'{addr}:{port}' if port is not None else addr or '-'

def packet_lines(report, view, display, selection=0, selected=None, height=28):
    a=report.get('analysis') or {}
    out=[f"BLOODTRACE 0.5.0 | {view.upper()} | {report['elapsed_seconds']:.1f}s",
         f"{sum(x['window_pps'] for x in report['interfaces']):,.1f} PPS | {sum(x.get('window_mbps',0) for x in report['interfaces']):.3f} Mbps (sum of observations)",
         f"Sample {a.get('sampled',0)}/{a.get('window_total',0)} window observations | BPF {ascii(report.get('filter',''))}"]
    if any(x['pcap_stats'] is None or x['pcap_stats']['kernel_dropped'] or x['pcap_stats']['interface_dropped'] or x['capacity_evictions_total'] for x in report['interfaces']):
        out.append('WARNING: capture stats unknown or drops/evictions observed; results incomplete')
    if view=='packets':
        packets=list(reversed(filter_packets(a.get('packets',[]),display)))
        out.append(f"Display {ascii(display)} | {len(packets)} visible (newest first)")
        out.append("  #    INTERFACE     PROTO       SOURCE -> DESTINATION | WIRE | HINT")
        n=max(2,height-len(out)-5)
        selection=max(0,min(selection,len(packets)-1))
        start=max(0,selection-n+1)
        for i,p in enumerate(packets[start:start+n],start):
            src=endpoint(p['src'] or p['src_mac'],p['sport'] if p['has_ports'] else None)
            dst=endpoint(p['dst'] or p['dst_mac'],p['dport'] if p['has_ports'] else None)
            proto=p['transport'] if p['transport']!='unknown' else '/'.join(p['layers'][-2:]) or 'unknown'
            out.append(f"{'>' if i==selection else ' '} {p['number']:>4}  {ascii(p['interface']):<13} {proto:<10} {src} -> {dst} | {p['wire']} B | {p['app_hint']} {'['+p['status']+']' if p['status']!='ok' else ''}")
        if not packets: out.append('No matching sample packets yet.')
    elif view=='header':
        p=selected
        if p is None: return out+['No packet selected. Press 1 then Enter.']
        out += [f"Packet #{p['number']} on {ascii(p['interface'])} | {p['sec']}.{p['fraction']:0{9 if p['nano'] else 6}d} | {p['captured']}/{p['wire']} bytes",
                "Layers: "+' / '.join(p['layers']),f"Status: {p['status']} | EtherType 0x{p['ethertype']:04x}",
                f"MAC {p['src_mac']} -> {p['dst_mac']}",f"IP {p['src']} -> {p['dst']} | IP{p['ip_version']} protocol {p['ip_protocol']} TTL/Hop {p['ttl']}",
                f"Transport {p['transport']} | ports {p['sport']} -> {p['dport']}" if p['has_ports'] else f"Transport {p['transport']}",
                f"Application hint: {p['app_hint'] or 'none'} (not verified application identity)"]
        if p['transport']=='TCP': out.append(f"TCP flags 0x{p['tcp_flags']:03x} | seq {p['tcp_seq']} ack {p['tcp_ack']}")
        if p['transport'] in ('ICMP','ICMPv6'): out.append(f"ICMP type {p['icmp_type']} code {p['icmp_code']}")
        if p['vlans']: out.append(f"VLAN IDs: {p['vlans']}")
        if p['mpls_labels']: out.append(f"MPLS labels {p['mpls_labels']} TTL {p['mpls_ttls']} TC {p['mpls_tc']}")
        if p['tunnel']: out.append(f"{p['tunnel']} VNI {p['vni']} outer {p['outer_src']} -> {p['outer_dst']}")
        if p['dns_header']: out.append(f"DNS candidate header: ID {p['dns_id']} flags 0x{p['dns_flags']:04x} questions {p['dns_questions']}")
    elif view=='protocols':
        out.append('PROTOCOL        OBSERVATIONS   % OF SAMPLE (not filtered)')
        for x in a.get('protocols',[]): out.append(f"{x['protocol']:<16} {x['packets']:>8} {100*x['packets']/max(1,a['sampled']):>9.1f}%")
        out.append(f"Parse statuses: {a.get('statuses',{})}")
    elif view=='flows':
        out.append('TOP DIRECTIONAL FLOWS BY WIRE BYTES (sample; not filtered)')
        for x in a.get('flows',[]): out.append(f"{ascii(x['interface'])} {x['protocol']} {endpoint(x['src'],x['sport'])} -> {endpoint(x['dst'],x['dport'])} | {x['packets']} pkts | {x['bytes']} B")
    elif view=='talkers':
        out.append('TOP SOURCES BY WIRE BYTES (sample; not filtered)')
        for x in a.get('top_talkers',[]): out.append(f"{ascii(x['interface'])} {x['src']:<40} {x['bytes']:>12,} B")
    return out

class Dashboard:
    def __init__(self, view="overview", display=""):
        self.enabled=sys.stdin.isatty() and sys.stdout.isatty() and os.environ.get('TERM') not in (None,'dumb')
        self.saved=None; self.history=collections.defaultdict(lambda:collections.deque(maxlen=48))
        self.detail=False; self.stage=0; self.paused=False; self.last=None
        self.view=view; self.display=display; self.selection=0; self.selected=None; self.edit=None; self.message=""; self.pending=""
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
        if self.paused and not force: return
        self.last=report
        if not force:
            for x in report['interfaces']: self.history[x['interface']].append(x['window_pps'])
        width,height=shutil.get_terminal_size((100,28)); width=max(1,width-1); height=max(2,height)
        content=lines(report,self.history,self.detail,self.stage,self.paused) if self.view=='overview' else packet_lines(report,self.view,self.display,self.selection,self.selected,height)
        if self.edit is not None: content.insert(1,'Display filter (Enter apply, Esc cancel): '+ascii(self.edit))
        if self.message: content.insert(1,self.message)
        if not self.enabled:
            print('\n'.join(content),flush=True); return
        width,height=shutil.get_terminal_size((100,28)); width=max(1,width-1); height=max(2,height)
        clipped=content[:max(1,height-3)]
        if len(content)>len(clipped) and clipped: clipped[-1]='... resize terminal or switch view ...'
        colored=[]
        for i,line in enumerate(clipped):
            color='\x1b[91;1m' if i==0 else '\x1b[93m' if 'WARNING' in line or 'ERROR' in line else '\x1b[96;1m' if line.startswith(('INTERFACES','PACKET CORRELATION')) else '\x1b[0m'
            colored.append(color+line[:width]+'\x1b[0m')
        footer='[i] Path  [1] Packets  [2] Flows  [3] Protocols  [4] Talkers'
        footer2='[j/k] Select  [Enter] Header  [/] Filter  [p] Pause  [q] Quit'
        sys.stdout.write('\x1b[H\x1b[2J'+'\n'.join(colored)+'\n\x1b[90m'+footer[:width]+'\n'+footer2[:width]+'\x1b[0m'); sys.stdout.flush()
    def wait(self, stop, seconds):
        import time
        until=time.monotonic()+seconds
        while not stop.is_set() and time.monotonic()<until:
            remaining=max(0,until-time.monotonic())
            if not self.enabled: stop.wait(remaining); return
            ready,_,_=select.select([sys.stdin],[],[],min(.1,remaining))
            if not ready: continue
            chunk=os.read(sys.stdin.fileno(),64).decode(errors='ignore')
            if not chunk: stop.set(); return
            # Handle arrow escape sequences; j/k are always available.
            self.pending+=chunk
            if self.pending.endswith('\x1b[') and self.edit is None: continue
            keys=self.pending.replace('\x1b[A','k').replace('\x1b[B','j'); self.pending=''
            for raw in keys:
                key=raw.lower()
                if self.edit is not None:
                    if raw=='\x1b': self.edit=None; self.message=''
                    elif raw in ('\r','\n'):
                        try: parse_display(self.edit); self.display=self.edit; self.edit=None; self.view='packets'; self.selection=0; self.message=''
                        except ValueError as e: self.message='Invalid display filter: '+str(e)
                    elif raw in ('\x7f','\b'): self.edit=self.edit[:-1]
                    elif raw.isprintable() and len(self.edit)<512: self.edit+=raw
                elif key=='q': stop.set(); return
                elif key in ('p',' '): self.paused=not self.paused
                elif key=='d': self.detail=True; self.view='overview'
                elif key=='i': self.detail=False; self.view='overview'
                elif key=='n': self.stage+=1; self.detail=True; self.view='overview'
                elif key=='b': self.stage-=1; self.detail=True; self.view='overview'
                elif key in ('1','2','3','4'): self.view={'1':'packets','2':'flows','3':'protocols','4':'talkers'}[key]; self.selection=0
                elif key=='/': self.edit=self.display; self.message=''
                elif key in ('j','k'): self.selection=max(0,self.selection+(1 if key=='j' else -1))
                elif raw in ('\r','\n'):
                    if self.view=='packets' and self.last:
                        packets=list(reversed(filter_packets((self.last.get('analysis') or {}).get('packets',[]),self.display)))
                        if packets: self.selected=packets[min(self.selection,len(packets)-1)]; self.view='header'
                else: continue
                if self.last is not None: self.draw(self.last,force=True)
