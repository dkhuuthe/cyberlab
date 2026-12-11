#!/bin/bash
set -Eeuo pipefail
cd "$(dirname "$0")"
sha256sum -c MANIFEST.sha256 --quiet
if [[ ${1:-} == --check ]]; then if [[ -z ${ML_PYTHON:-} && -x /opt/cyberlab-ml/.venv/bin/python ]]; then export ML_PYTHON=/opt/cyberlab-ml/.venv/bin/python; fi; bash build.sh --python-only; exit; fi
[[ ${1:-} == --upgrade && $EUID == 0 ]] || exit 2
src=$PWD; app=/opt/cyberlab-ml; admin=/opt/cyberlab-admin
exec 9>/run/lock/cyberlab-access-deploy.lock; flock -n 9
(cd "$app"; sha256sum -c "$src/upgrade/BASE.sha256")
[[ ! -e "$app/workflow.py" ]]
[[ $(cat "$app/VERSION") == 0.6.5.1.2.5.4 ]]
systemctl is-active --quiet cyberlab-ml cyberlab-admin
read -rp 'All jobs idle and continuous learning paused? Type YES: ' yes; [[ $yes == YES ]]
b=$(mktemp -d /var/backups/cyberlab-v0651255-XXXXXX); chmod 700 "$b"; mkdir "$b/ml"; echo "Backup: $b"
mapfile -t files < upgrade/runtime-files.txt
for f in "${files[@]}"; do [[ $f == workflow.py ]] || cp -a "$app/$f" "$b/ml/"; done

restore(){ systemctl stop cyberlab-ml; for f in "${files[@]}"; do if [[ $f == workflow.py ]]; then rm -f "$app/$f"; else cp -a "$b/ml/$f" "$app/"; fi; done; systemctl start cyberlab-ml; }
trap restore ERR
systemctl stop cyberlab-ml
for f in "${files[@]}"; do if [[ $f == VERSION ]]; then install -m644 VERSION "$app/"; else install -m644 "ml/$f" "$app/"; fi; done

systemctl start cyberlab-ml
sleep 3
systemctl is-active --quiet cyberlab-ml
curl -fsS --max-time 5 http://127.0.0.1:18081/ >/dev/null
[[ $(curl -s --max-time 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:18082/api/risk) == 401 ]]
trap - ERR
