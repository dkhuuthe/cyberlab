#!/usr/bin/python3
"""Local, fixed-purpose recovery; no network listener."""
import pathlib, subprocess, json, sys, time
P=pathlib.Path('/sys/class/net')
MAC='00:c0:ca:bc:fd:79'
SERVICES=('cyberlab-network','hostapd','dnsmasq','rust-ids')
def run(*args):
    return subprocess.check_output(args, text=True, timeout=15).strip()
def active(s):
    return subprocess.run(['systemctl','is-active','--quiet',s],timeout=5).returncode==0
def hardware(name):
    try:
        p=P/name
        d=(p/'device').resolve(strict=True)
        return ((p/'address').read_text().strip()==MAC and (d/'driver').resolve(strict=True).name=='mt76x2u' and any((a/'idVendor').is_file() and (a/'idProduct').is_file() and (a/'idVendor').read_text().strip()=='0e8d' and (a/'idProduct').read_text().strip()=='7612' for a in d.parents))
    except OSError:
        return False
def firewall():
    if not active('cyberlab-firewall'): return False
    try:
        items=json.loads(run('nft','-j','list','table','inet','cyberlab'))['nftables']
        chains={x['chain']['name']:x['chain'] for x in items if 'chain' in x}
        return all(chains.get(n,{}).get('hook')==h and any(x.get('rule',{}).get('chain')==n for x in items) for n,h in [('prerouting_guard','prerouting'),('input_guard','input'),('forward_guard','forward'),('postrouting_nat','postrouting')])
    except (ValueError,KeyError,subprocess.SubprocessError): return False
def healthy():
    if not hardware('wlan0') or not all(active(s) for s in SERVICES): return False
    try:
        info=run('iw','dev','wlan0','info')
        addr=json.loads(run('ip','-j','-4','addr','show','dev','wlan0'))
        return 'type AP' in info and 'ssid NW' in info and 'channel 11 (2462 MHz), width: 20 MHz' in info and any(a.get('local')=='192.168.50.1' and a.get('prefixlen')==24 for i in addr for a in i['addr_info'])
    except (ValueError,KeyError,subprocess.SubprocessError): return False
def recover():
    if healthy(): return
    if not hardware('wlan0') and not hardware('wlanlab'): return
    if (P/'wlan0').exists() and not hardware('wlan0'): raise RuntimeError('wrong wlan0; refusing recovery')
    if not firewall(): raise RuntimeError('firewall guard failed; refusing recovery')
    print('Recovering CyberLab radio',flush=True)
    try:
        run('systemctl','stop',*reversed(SERVICES))
        run('systemctl','restart','cyberlab-radio-map')
        if not hardware('wlan0') or not firewall(): raise RuntimeError('post-map guard failed')
        for s in SERVICES: run('systemctl','start',s)
        if not healthy(): raise RuntimeError('health check failed')
        print('Recovery successful',flush=True)
    except Exception:
        try: run('systemctl','stop',*reversed(SERVICES))
        except Exception as e: print('Cleanup failed:',e,file=sys.stderr)
        raise
if __name__=='__main__':
    try: recover()
    except Exception as e: print(str(e),file=sys.stderr); sys.exit(1)
