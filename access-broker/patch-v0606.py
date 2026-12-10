from pathlib import Path
import sys

def patch(s):
    if 'internet_blocked' in s:raise ValueError('already patched')
    names=('access_tcp','access_udp','access_in_tcp','access_in_udp')
    for name in names:
        if f'set {name} ' not in s:raise ValueError('missing '+name)
    lines=s.splitlines();out=[];counts={n:0 for n in names};blocks=0
    for line in lines:
        if 'set protected_networks {' in line:
            out.extend('    set '+n+'_perm { type ipv4_addr . ipv4_addr . inet_service; size 128; }' for n in names)
            out.append('    set internet_blocked { type ipv4_addr; size 128; }')
        for n in names:
            if '@'+n+' accept' in line:
                out.append(line.replace('@'+n+' accept','@'+n+'_perm accept'));counts[n]+=1
        if 'iifname "wlan0" oifname "eth0" meta nfproto ipv4 counter accept' in line:
            out.append('        iifname "wlan0" oifname "eth0" ip saddr @internet_blocked counter drop');blocks+=1
        if 'iifname "eth0" oifname "wlan0" ip daddr 192.168.50.0/24 ct state established,related' in line:
            out.append('        iifname "eth0" oifname "wlan0" ip daddr @internet_blocked counter drop');blocks+=1
        out.append(line)
    if blocks!=2 or any(v!=3 for v in counts.values()):raise ValueError(f'unexpected anchors {counts}, {blocks}')
    return '\n'.join(out)+'\n'
if __name__=='__main__':
    with Path(sys.argv[2]).open('x') as f:f.write(patch(Path(sys.argv[1]).read_text()))
