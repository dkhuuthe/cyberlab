#!/bin/bash
set -euo pipefail
[[ $EUID == 0 ]] || { echo 'Run with sudo'; exit 1; }
cd "$(dirname "$0")"
sha256sum -c MANIFEST.sha256
[[ ${1:-} == --apply ]] || { echo 'Use --apply after reading README'; exit 1; }
[[ $(cat /sys/class/net/wlan0/address) == 2c:cf:67:aa:07:0d && $(cat /sys/class/net/wlan1/address) == 00:c0:ca:bc:fd:79 ]]
[[ $(basename "$(readlink -f /sys/class/net/wlan1/device/driver)") == mt76x2u ]]
ip route get 1.1.1.1 | grep -q 'dev eth0'
N=/etc/netplan/90-NM-f57bf8f2-831f-3439-ab77-a474ad21d5ae.yaml
python3 - "$N" <<'PY'
import yaml,sys
n=yaml.safe_load(open(sys.argv[1]))['network']
assert set(n)<= {'version','renderer','wifis'} and set(n['wifis'])=={'wlan0'}
assert set(n['wifis']['wlan0']['access-points'])=={'WN'}
PY
for f in /etc/systemd/network/10-cyberlab-{internal,usb}.link /etc/systemd/system/cyberlab-radio-map.service /usr/local/sbin/cyberlab-radio-map /etc/NetworkManager/conf.d/99-z-cyberlab-radio.conf; do [[ ! -e $f ]]; done
for s in cyberlab-network hostapd dnsmasq rust-ids; do [[ ! -e /etc/systemd/system/$s.service.d/90-radio-guard.conf ]]; done
[[ -f /etc/hostapd/cyberlab.conf ]]
grep -qx 'interface=wlan0' /etc/hostapd/cyberlab.conf
grep -qx 'ssid=NW' /etc/hostapd/cyberlab.conf
grep -qx 'channel=11' /etc/hostapd/cyberlab.conf
grep -qx 'hw_mode=g' /etc/hostapd/cyberlab.conf
grep -qx 'ap_isolate=1' /etc/hostapd/cyberlab.conf
read -r -p 'Ethernet SSH verified? Stage migration for next reboot (YES): ' answer
[[ $answer == YES ]]
B=/var/backups/cyberlab-radio-$(date +%Y%m%d-%H%M%S)
install -d -m700 "$B"
cp -a "$N" "$B/netplan.yaml"
cp -a /etc/hostapd/cyberlab.conf "$B/hostapd.conf"
cp rollback.sh "$B/rollback.sh"
echo "Backup: $B"
trap 'echo "Staging failed. Run sudo bash $B/rollback.sh $B before reboot." >&2' ERR
install -D -m644 internal.link /etc/systemd/network/10-cyberlab-internal.link
install -D -m644 usb.link /etc/systemd/network/10-cyberlab-usb.link
install -D -m755 radio-map.sh /usr/local/sbin/cyberlab-radio-map
install -D -m644 radio-map.service /etc/systemd/system/cyberlab-radio-map.service
install -D -m644 nm.conf /etc/NetworkManager/conf.d/99-z-cyberlab-radio.conf
for s in cyberlab-network hostapd dnsmasq rust-ids; do
  install -d /etc/systemd/system/$s.service.d
  if [[ $s == cyberlab-network ]]; then dep=cyberlab-radio-map.service; else dep=cyberlab-network.service; fi
  printf '[Unit]\nRequires=%s\nAfter=%s\n[Service]\nExecStartPre=/usr/local/sbin/cyberlab-radio-map --guard\n' "$dep" "$dep" > /etc/systemd/system/$s.service.d/90-radio-guard.conf
done
# oneshot network service guard runs after mapping, before assigning IP.
python3 - <<'PY'
from pathlib import Path
p=Path('/etc/hostapd/cyberlab.conf')
s=p.read_text().splitlines(); keys={'ieee80211n':'1','ieee80211ac':'0','ht_capab':'','vht_capab':'','vht_oper_chwidth':'','vht_oper_centr_freq_seg0_idx':'','vht_oper_centr_freq_seg1_idx':''}
s=[l for l in s if l.split('=',1)[0].strip() not in keys]
s += [k+'='+v for k,v in keys.items() if v]; p.write_text('\n'.join(s)+'\n')
PY
rm "$N"
netplan generate
systemctl daemon-reload
systemd-analyze verify cyberlab-radio-map.service cyberlab-network.service hostapd.service dnsmasq.service rust-ids.service
 echo "Staged. No live restart. Reboot manually: sudo reboot. Rollback: sudo bash $B/rollback.sh $B"
