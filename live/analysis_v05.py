"""Presentation/aggregation of bounded Blood-dissected header records (no payload parsing)."""
from collections import Counter
import ipaddress
import shlex
import json
import os
from pathlib import Path

def parse_display(expression):
    """AND of exact terms; no eval, no regex, no BPF execution."""
    if len(expression)>512: raise ValueError('display filter too long (512 chars max)')
    terms=[]
    for token in shlex.split(expression):
        key,sep,value=token.partition('=')
        if not sep: key,value='protocol',key
        if key not in ('protocol','src','dst','port','iface','status','hint'): raise ValueError(f'unknown display filter field {key!r}')
        if not value: raise ValueError(f'empty value for {key}')
        if key=='port':
            try: value=int(value)
            except ValueError: raise ValueError('port must be 0–65535')
            if not 0<=value<=65535: raise ValueError('port must be 0–65535')
        if key in ('src','dst'):
            try: value=str(ipaddress.ip_address(value))
            except ValueError: raise ValueError('src/dst must be IP addresses')
        terms.append((key,value))
    return terms

def filter_packets(packets, expression):
    terms=parse_display(expression)
    def ip(s):
        try: return str(ipaddress.ip_address(s))
        except ValueError: return s
    def match(p):
        for k,v in terms:
            if k=='protocol':
                if str(v).lower() not in {str(x).lower() for x in [p['transport'],*p['layers']]}: return False
            elif k=='port':
                if not p['has_ports'] or v not in (p['sport'],p['dport']): return False
            elif k in ('src','dst'):
                if ip(p[k])!=v: return False
            elif k=='iface':
                if p['interface']!=v: return False
            elif k=='status':
                if p['status'].lower()!=v.lower(): return False
            elif k=='hint':
                if not p['app_hint'].lower().startswith(v.lower()): return False
        return True
    return [p for p in packets if match(p)]

def aggregate(packets, total):
    protocols=Counter(); flows=Counter(); flow_bytes=Counter(); talkers=Counter(); statuses=Counter()
    for p in packets:
        # Protocol label is structural/identifier-based, not application port inference.
        protocol=p['transport'] if p['transport']!='unknown' else (p['layers'][-1] if len(p['layers'])>1 else 'unknown')
        protocols[protocol]+=1; statuses[p['status']]+=1
        if p['src']:
            talkers[(p['interface'],p['src'])]+=p['wire']
        if p['src'] and p['dst']:
            k=(p['interface'],p['src'],p['sport'] if p['has_ports'] else None,p['dst'],p['dport'] if p['has_ports'] else None,protocol)
            flows[k]+=1; flow_bytes[k]+=p['wire']
    return dict(sampled=len(packets),window_total=total,
                protocols=[dict(protocol=k,packets=v) for k,v in protocols.most_common(32)],
                statuses=dict(statuses),
                flows=[dict(interface=k[0],src=k[1],sport=k[2],dst=k[3],dport=k[4],protocol=k[5],packets=flows[k],bytes=b)
                       for k,b in flow_bytes.most_common(32)],
                top_talkers=[dict(interface=k[0],src=k[1],bytes=v) for k,v in talkers.most_common(32)])

def export_window(path, records, header):
    # Deliberately exclusive, private, no symlink overwrite; call after privilege drop.
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:
        f.write(header); f.writelines(records)
