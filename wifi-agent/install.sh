#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
[[ ${1:-} == --apply && $EUID == 0 ]]
sha256sum -c MANIFEST.sha256
[[ -x target/release/cyberlab-wifi && -x /usr/sbin/iw ]]
for p in /usr/local/bin/cyberlab-wifi /etc/systemd/system/cyberlab-wifi.{service,timer}; do [[ ! -e $p ]] || { echo "Already installed: $p"; exit 1; }; done
install -m755 target/release/cyberlab-wifi /usr/local/bin/
install -m644 cyberlab-wifi.{service,timer} /etc/systemd/system/
systemctl daemon-reload
systemctl start cyberlab-wifi.service
systemctl enable --now cyberlab-wifi.timer
