#!/bin/bash
set -euo pipefail
[[ $EUID == 0 ]]
systemctl disable --now cyberlab-storage.timer
systemctl stop cyberlab-storage.service
rm -f /etc/systemd/system/cyberlab-storage.{service,timer} /opt/cyberlab-storage/storage.py
rmdir /opt/cyberlab-storage
systemctl daemon-reload
# Preserve reports and archives.
