#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
sha256sum -c MANIFEST.sha256
python3 -B -m unittest -v test_storage
case "${1:-}" in
 --check) exit 0;;
 --apply) [[ $EUID == 0 ]];;
 *) echo 'Use --check or --apply'; exit 2;;
esac
for p in /opt/cyberlab-storage /etc/systemd/system/cyberlab-storage.service /etc/systemd/system/cyberlab-storage.timer; do [[ ! -e "$p" ]] || { echo "Already exists: $p"; exit 1; }; done
install -d -m 755 /opt/cyberlab-storage
install -m 644 storage.py /opt/cyberlab-storage/
install -m 644 cyberlab-storage.{service,timer} /etc/systemd/system/
systemctl daemon-reload
systemctl start cyberlab-storage.service
systemctl enable --now cyberlab-storage.timer
