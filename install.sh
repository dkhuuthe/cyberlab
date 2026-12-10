#!/bin/bash
set -Eeuo pipefail
cd "$(dirname "$0")"
sha256sum -c MANIFEST.sha256
[[ ${1:-} == --check ]] && { (cd ml; python3 -m unittest test_wifi test_events test_channel); exit; }
[[ ${1:-} == --upgrade && $EUID == 0 ]] || { echo 'Use --check or sudo --upgrade (existing v0651242 only)'; exit 2; }
src=$PWD; app=/opt/cyberlab-ml; bin=/usr/local/bin/cyberlab-wifi
[[ -x wifi-agent/target/release/cyberlab-wifi && -x $bin ]]
(cd "$app"; sha256sum -c "$src/upgrade/BASE.sha256")
systemctl is-active --quiet cyberlab-ml; systemctl is-active --quiet cyberlab-wifi.timer
read -rp 'All ML/AI jobs idle and continuous learning paused? Type YES: ' yes
[[ $yes == YES ]]
exec 9>/run/lock/cyberlab-access-deploy.lock; flock -n 9
b=$(mktemp -d /var/backups/cyberlab-v0651243-XXXXXX); chmod 700 "$b"; echo "Backup: $b"
cp -a "$app/"{index.html,wifi_soc.py} "$bin" "$b/"
trap 'bash rollback.sh "$b"' ERR
systemctl stop cyberlab-wifi.timer cyberlab-wifi.service cyberlab-ml
install -m755 wifi-agent/target/release/cyberlab-wifi "$bin"
install -m644 ml/index.html ml/wifi_soc.py "$app/"
systemctl start cyberlab-wifi.service
runuser -u cyberlab-ml -- python3 -c 'import json; d=json.load(open("/var/lib/cyberlab-wifi/snapshot.json")); assert d["status"]=="ok" and d["backend"]=="nl80211",d["status"]'
systemctl start cyberlab-wifi.timer cyberlab-ml
sleep 3
systemctl is-active --quiet cyberlab-ml
[[ $(curl -s --max-time 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:18082/api/wifi) == 401 ]]
trap - ERR
