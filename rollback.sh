#!/bin/bash
set -euo pipefail
[[ $EUID == 0 && ${1:-} == /var/backups/cyberlab-v0651243-* ]]
b=$1; for f in index.html wifi_soc.py cyberlab-wifi; do [[ -f $b/$f ]]; done
systemctl stop cyberlab-wifi.timer cyberlab-wifi.service cyberlab-ml
cp -a "$b/"{index.html,wifi_soc.py} /opt/cyberlab-ml/
cp -a "$b/cyberlab-wifi" /usr/local/bin/
systemctl start cyberlab-wifi.service cyberlab-wifi.timer cyberlab-ml
