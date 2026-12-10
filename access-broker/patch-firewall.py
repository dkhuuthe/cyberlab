#!/usr/bin/env python3
"""Generate candidate only; never modify live firewall. Exact v0602 anchors."""
import sys
from pathlib import Path

def patch(s):
    if 'access_in_tcp' in s or 'access_in_udp' in s:raise ValueError('already patched or incompatible')
    def before(anchor, lines):
        nonlocal s
        if s.count(anchor)!=1:raise ValueError('unexpected firewall anchor: '+anchor)
        s=s.replace(anchor,lines+'\n        '+anchor,1)
    before('set protected_networks {','set access_in_tcp { type ipv4_addr . ipv4_addr . inet_service; flags timeout; size 128; }\n    set access_in_udp { type ipv4_addr . ipv4_addr . inet_service; flags timeout; size 128; }')
    # This anchor occurs twice; scope to prerouting chain.
    a,b=s.split('chain input_guard {',1)
    anchor='iifname "wlan0" ip daddr @protected_networks counter drop'
    if a.count(anchor)!=1:raise ValueError('unexpected prerouting')
    a=a.replace(anchor,'\n        '.join([f'iifname "wlan0" ct state established ct direction reply ip daddr . ip saddr . {p} sport @access_in_{p} accept' for p in ('tcp','udp')]+[anchor]))
    s=a+'chain input_guard {'+b
    anchor='iifname "eth0" oifname "wlan0" ip saddr 192.168.2.0/24 drop'
    before(anchor,'\n        '.join([f'iifname "eth0" oifname "wlan0" ct state new,established ct direction original ip saddr . ip daddr . {p} dport @access_in_{p} accept' for p in ('tcp','udp')]+[f'iifname "wlan0" oifname "eth0" ct state established ct direction reply ip daddr . ip saddr . {p} sport @access_in_{p} accept' for p in ('tcp','udp')]))
    return s
if __name__=='__main__':
    if len(sys.argv)!=3:raise SystemExit('usage: patch-firewall.py INPUT NEW_OUTPUT')
    result=patch(Path(sys.argv[1]).read_text())
    with Path(sys.argv[2]).open('x') as f:f.write(result)
