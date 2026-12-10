#!/usr/bin/env python3
"""Read-only smoke test, run as cyberlab-ml on Pi."""
import socket,json
with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
 s.settimeout(12);s.connect('/run/cyberlab-access/control.sock');s.sendall(b'{"action":"overview"}\n')
 with s.makefile('rb') as f:r=json.loads(f.readline(262145))
assert r.get('ok') and r.get('version')=='0.6.0.6',r.get('error','wrong broker version')
print('PASS: broker overview; approved:',len(r['allowed']),'active:',len(r['active']))
