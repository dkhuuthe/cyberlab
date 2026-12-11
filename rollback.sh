#!/bin/bash
set -Eeuo pipefail
cd "$(dirname "$0")"
b=${1:?backup directory required}; [[ $EUID == 0 && $b =~ ^/var/backups/cyberlab-v0651254-[A-Za-z0-9]+$ ]]
app=/opt/cyberlab-ml
exec 9>/run/lock/cyberlab-access-deploy.lock; flock -n 9
[[ $(cat "$app/VERSION") == 0.6.5.1.2.5.4 ]]
mapfile -t files < upgrade/runtime-files.txt
for f in "${files[@]}"; do [[ -f $b/ml/$f ]]; done
[[ -f $b/admin.html ]]
read -rp 'All jobs idle? Type YES: ' yes; [[ $yes == YES ]]
systemctl stop cyberlab-ml
for f in "${files[@]}"; do cp -a "$b/ml/$f" "$app/"; done
cp -a "$b/admin.html" /opt/cyberlab-admin/index.html
systemctl start cyberlab-ml
