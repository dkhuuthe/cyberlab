#!/bin/bash
set -Eeuo pipefail
cd "$(dirname "$0")"
sha256sum -c MANIFEST.sha256
if [[ ${1:-} == --check ]]; then (cd ml; python3 -m unittest test_investigation_storage test_evidence_graph test_investigation_lifecycle test_unified_investigations test_wifi_correlation test_wifi_reports test_wifi_baseline test_wifi_analysis test_wifi_risk test_channel test_events test_wifi); exit; fi
[[ ${1:-} == --upgrade && $EUID == 0 ]] || exit 2
src=$PWD; app=/opt/cyberlab-ml
exec 9>/run/lock/cyberlab-access-deploy.lock; flock -n 9
(cd "$app"; sha256sum -c "$src/upgrade/BASE.sha256")
[[ ! -e $app/investigation_storage.py ]]
[[ $(cat "$app/VERSION") == 0.6.5.1.2.5.1 ]]
(cd /opt/cyberlab-admin; sha256sum -c "$src/upgrade/ADMIN.sha256")
systemctl is-active --quiet cyberlab-ml
read -rp 'All ML/AI jobs idle and continuous learning paused? Type YES: ' yes
[[ $yes == YES ]]
b=$(mktemp -d /var/backups/cyberlab-v0651252-XXXXXX); chmod 700 "$b"; echo "Backup: $b"
cp -a "$app/"{server.py,index.html,investigation_lifecycle.py,unified_investigations.py,VERSION} "$b/"
cp -a /opt/cyberlab-admin/index.html "$b/admin-index.html"
restore(){ systemctl stop cyberlab-ml; cp -a "$b/"{server.py,index.html,investigation_lifecycle.py,unified_investigations.py,VERSION} "$app/"; rm -f "$app/investigation_storage.py"; cp -a "$b/admin-index.html" /opt/cyberlab-admin/index.html; systemctl start cyberlab-ml; }
trap 'restore' ERR
systemctl stop cyberlab-ml
install -m644 ml/{server.py,index.html,investigation_lifecycle.py,unified_investigations.py,investigation_storage.py} "$app/"
install -m644 admin/index.html /opt/cyberlab-admin/index.html
install -m644 VERSION "$app/"
systemctl start cyberlab-ml
sleep 3
systemctl is-active --quiet cyberlab-ml
[[ $(curl -s --max-time 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:18082/api/risk) == 401 ]]
[[ $(curl -s --max-time 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:18082/api/investigations) == 401 ]]
trap - ERR
