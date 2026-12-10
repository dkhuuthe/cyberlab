#!/bin/bash
set -euo pipefail
b=${1:?Specify backup directory}; [[ $b =~ ^/var/backups/cyberlab-v06512-[A-Za-z0-9]+$ ]]
[[ $(cat /opt/cyberlab-ml/VERSION) == 0.6.5.1.2 ]]
read -r -p 'Jobs idle? Type YES: ' yes; [[ $yes == YES ]]
sudo bash -s -- "$b" <<'ROOT'
set -euo pipefail
exec 9>/run/lock/cyberlab-access-deploy.lock; flock -n 9
b=$1; [[ $(cat "$b/VERSION") == 0.6.5.1.1.1 ]]; systemctl stop cyberlab-ml
cp -a "$b/index.html" "$b/server.py" "$b/VERSION" /opt/cyberlab-ml/
cp -a "$b/response_ai.py" /opt/cyberlab-ml/
rm -f /opt/cyberlab-ml/response_control.py
systemctl start cyberlab-ml
ROOT
