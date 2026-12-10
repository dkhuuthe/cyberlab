#!/bin/bash
set -euo pipefail
systemctl is-active cyberlab-wifi.timer
systemctl list-timers cyberlab-wifi.timer
python3 -m json.tool /var/lib/cyberlab-wifi/snapshot.json
