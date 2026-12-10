#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
sha256sum -c MANIFEST.sha256
python3 -B test_recovery.py
[[ ${1:-} == --check ]] && exit 0
[[ ${1:-} == --apply && $EUID == 0 ]] || { echo 'Use sudo bash install.sh --apply'; exit 1; }
for c in ip iw nft systemctl python3; do command -v "$c" >/dev/null; done
[[ -x /usr/local/sbin/cyberlab-radio-map ]]
for s in cyberlab-network hostapd dnsmasq rust-ids; do
  grep -q 'cyberlab-radio-map --guard' "/etc/systemd/system/$s.service.d/90-radio-guard.conf"
  [[ ! -e /etc/systemd/system/$s.service.d/91-radio-hotplug.conf ]]
done
for f in /usr/local/lib/cyberlab-radio/recovery.py /etc/systemd/system/cyberlab-radio-recovery.{service,timer}; do [[ ! -e $f ]]; done
ip route get 1.1.1.1 | grep -q 'dev eth0'
python3 -B -c 'import recovery; assert recovery.hardware("wlan0") or recovery.hardware("wlanlab"); assert recovery.firewall()'
read -r -p 'Ethernet SSH verified, packet capture stopped, enable automatic recovery? YES: ' a
[[ $a == YES ]]
trap 'echo "Installation incomplete; run sudo bash rollback.sh" >&2' ERR
install -D -m644 recovery.py /usr/local/lib/cyberlab-radio/recovery.py
for f in cyberlab-radio-recovery.{service,timer}; do install -m644 "$f" /etc/systemd/system/; done
for s in hostapd dnsmasq rust-ids; do
  printf '[Unit]\nBindsTo=sys-subsystem-net-devices-wlan0.device\nAfter=sys-subsystem-net-devices-wlan0.device\n' > "/etc/systemd/system/$s.service.d/91-radio-hotplug.conf"
done
systemctl daemon-reload
systemctl enable --now cyberlab-radio-recovery.timer
systemctl start cyberlab-radio-recovery.service
