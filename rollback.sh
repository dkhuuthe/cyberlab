#!/bin/bash
set -Eeuo pipefail
b=${1:?backup directory required}; [[ $EUID == 0 && $b =~ ^/var/backups/cyberlab-v0651252-[A-Za-z0-9]+$ ]]
app=/opt/cyberlab-ml
exec 9>/run/lock/cyberlab-access-deploy.lock; flock -n 9
[[ $(cat "$app/VERSION") == 0.6.5.1.2.5.2 ]]
for f in server.py index.html investigation_lifecycle.py unified_investigations.py VERSION admin-index.html; do [[ -f $b/$f ]]; done
read -rp 'All jobs idle? Type YES: ' yes; [[ $yes == YES ]]
systemctl stop cyberlab-ml
cp -a "$b/"{server.py,index.html,investigation_lifecycle.py,unified_investigations.py,VERSION} "$app/"
rm -f "$app/investigation_storage.py"
cp -a "$b/admin-index.html" /opt/cyberlab-admin/index.html
systemctl start cyberlab-ml
