#!/bin/bash
set -Eeuo pipefail
cd "$(dirname "$0")"
sha256sum -c MANIFEST.sha256
if [[ ${1:-} == --check ]]; then (cd ml; python3 -m unittest test_graph_analyst test_investigation_storage test_evidence_graph test_investigation_lifecycle test_unified_investigations test_wifi_correlation test_wifi_reports test_wifi_baseline test_wifi_analysis test_wifi_risk test_channel test_events test_wifi); exit; fi
[[ ${1:-} == --upgrade && $EUID == 0 ]] || exit 2
src=$PWD; app=/opt/cyberlab-ml
exec 9>/run/lock/cyberlab-access-deploy.lock; flock -n 9
(cd "$app"; sha256sum -c "$src/upgrade/BASE.sha256")
[[ ! -e $app/graph_analyst.py ]]
[[ $(cat "$app/VERSION") == 0.6.5.1.2.5.2 ]]
systemctl is-active --quiet cyberlab-ml
read -rp 'All ML/AI jobs idle and continuous learning paused? Type YES: ' yes
[[ $yes == YES ]]
b=$(mktemp -d /var/backups/cyberlab-v0651253-XXXXXX); chmod 700 "$b"; echo "Backup: $b"
cp -a "$app/"{server.py,index.html,investigation_lifecycle.py,unified_investigations.py,VERSION} "$b/"
restore(){ systemctl stop cyberlab-ml; cp -a "$b/"{server.py,index.html,investigation_lifecycle.py,unified_investigations.py,VERSION} "$app/"; rm -f "$app/graph_analyst.py"; systemctl start cyberlab-ml; }
trap 'restore' ERR
systemctl stop cyberlab-ml
install -m644 ml/{server.py,index.html,investigation_lifecycle.py,unified_investigations.py,graph_analyst.py} "$app/"
install -m644 VERSION "$app/"
systemctl start cyberlab-ml
sleep 3
systemctl is-active --quiet cyberlab-ml
[[ $(curl -s --max-time 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:18082/api/risk) == 401 ]]
[[ $(curl -s --max-time 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:18082/api/investigations) == 401 ]]
trap - ERR
