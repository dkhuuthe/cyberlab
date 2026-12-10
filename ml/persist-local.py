import sys
from pathlib import Path
p=Path(sys.argv[1]);s=p.read_text()
for anchor,tag in [('iifname "wlan0" ip daddr @protected_networks counter drop','pre'),('iifname "wlan0" counter drop','input')]:
 start=s.index('chain '+('prerouting_guard' if tag=='pre' else 'input_guard'))
 end=s.index('\n    }',start);part=s[start:end]
 rule=f'iifname "wlan0" ip saddr 192.168.50.31 ip daddr 192.168.50.1 tcp sport 8096 ct state established ct direction reply counter accept comment "jellyfin-local-reply-{tag}"'
 if rule in part:continue
 if part.count(anchor)!=1:raise SystemExit('unexpected guard layout')
 s=s[:start]+part.replace(anchor,rule+'\n        '+anchor)+s[end:]
print(s,end='')
