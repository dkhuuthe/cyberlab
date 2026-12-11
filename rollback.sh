#!/bin/bash
set -Eeuo pipefail
cd "$(dirname "$0")"
b=${1:?backup directory required}; [[ $EUID == 0 && $b =~ ^/var/backups/cyberlab-v0651255-[A-Za-z0-9]+$ ]]
app=/opt/cyberlab-ml
exec 9>/run/lock/cyberlab-access-deploy.lock; flock -n 9
[[ $(cat "$app/VERSION") == 0.6.5.1.2.5.5 ]]
mapfile -t files < upgrade/runtime-files.txt
for f in "${files[@]}"; do [[ $f == workflow.py || -f $b/ml/$f ]]; done

read -rp 'All jobs idle? Type YES: ' yes; [[ $yes == YES ]]
systemctl stop cyberlab-ml
for f in "${files[@]}"; do if [[ $f == workflow.py ]]; then rm -f "$app/$f"; else cp -a "$b/ml/$f" "$app/"; fi; done

systemctl start cyberlab-ml
