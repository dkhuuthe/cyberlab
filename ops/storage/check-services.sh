#!/bin/bash
set -euo pipefail
systemctl status cyberlab-storage.timer --no-pager
systemctl show cyberlab-storage.service -p Result -p ExecMainStatus
sudo cat /var/lib/cyberlab-storage/report.json
