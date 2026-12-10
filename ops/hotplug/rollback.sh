#!/bin/bash
set -euo pipefail
[[ $EUID == 0 ]]
systemctl disable --now cyberlab-radio-recovery.timer || true
# Wait for an in-flight recovery rather than killing it midway.
for ((i=0;i<190;i++)); do
  state=$(systemctl show -p ActiveState --value cyberlab-radio-recovery.service)
  [[ $state != activating && $state != deactivating ]] && break
  sleep 1
done
[[ $state != activating && $state != deactivating ]]
rm -f /etc/systemd/system/cyberlab-radio-recovery.{service,timer} /usr/local/lib/cyberlab-radio/recovery.py
for s in hostapd dnsmasq rust-ids; do rm -f "/etc/systemd/system/$s.service.d/91-radio-hotplug.conf"; done
systemctl daemon-reload
