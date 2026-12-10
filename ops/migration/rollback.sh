#!/bin/bash
set -euo pipefail
[[ $EUID == 0 ]]
B=${1:?backup directory required}
[[ -f $B/netplan.yaml && -f $B/hostapd.conf ]]
cp -a "$B/netplan.yaml" /etc/netplan/90-NM-f57bf8f2-831f-3439-ab77-a474ad21d5ae.yaml
cp -a "$B/hostapd.conf" /etc/hostapd/cyberlab.conf
rm -f /etc/systemd/network/10-cyberlab-{internal,usb}.link /etc/systemd/system/cyberlab-radio-map.service /usr/local/sbin/cyberlab-radio-map /etc/NetworkManager/conf.d/99-z-cyberlab-radio.conf
for s in cyberlab-network hostapd dnsmasq rust-ids; do rm -f /etc/systemd/system/$s.service.d/90-radio-guard.conf; done
netplan generate
systemctl daemon-reload
echo 'Rollback staged. Reboot manually (unplug USB adapter if necessary).'
