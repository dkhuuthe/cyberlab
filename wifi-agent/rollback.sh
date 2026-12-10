#!/bin/bash
set -euo pipefail
[[ $EUID == 0 ]]
systemctl disable --now cyberlab-wifi.timer
systemctl stop cyberlab-wifi.service
rm -f /etc/systemd/system/cyberlab-wifi.{service,timer} /usr/local/bin/cyberlab-wifi
systemctl daemon-reload
