#!/bin/bash
set -Eeuo pipefail
cd -- "$(dirname -- "$0")"
[[ $EUID != 0 ]]
case ${1:-} in --check|--upgrade|--apply) ;; *) exit 2;; esac
bash build.sh --python-only
/opt/cyberlab-ml/.venv/bin/python -c 'import sklearn,numpy,joblib'
[[ $(cat /opt/cyberlab-ml/VERSION) == 0.6.5.1.1.1 ]]
[[ $1 != --check ]] || exit 0
read -r -p 'All jobs idle and continuous learning paused? Type YES: ' yes
[[ $yes == YES ]]
sudo bash -s -- "$PWD" <<'ROOT'
set -Eeuo pipefail
src=$1; app=/opt/cyberlab-ml; bin=/usr/local/bin/rust-file-intel
exec 9>/run/lock/cyberlab-access-deploy.lock; flock -n 9
[[ $(cat "$app/VERSION") == 0.6.5.1.1.1 ]]; systemctl is-active --quiet cyberlab-ml
b=$(mktemp -d /var/backups/cyberlab-v06512-XXXXXXXX); echo "Backup: $b"
cp -a "$app/index.html" "$app/server.py" "$app/VERSION" "$app/response_ai.py" "$b/"
mkdir "$b/stage"; cp "$b/index.html" "$b/server.py" "$b/stage/"
python3 "$src/scripts/patch-v06512.py" "$b/stage"
restore(){ set +e; rm -f "$app/response_control.py"; systemctl stop cyberlab-ml; cp -a "$b/index.html" "$b/server.py" "$b/VERSION" "$app/"; cp -a "$b/response_ai.py" "$app/"; systemctl start cyberlab-ml; }
trap 'restore; exit 1' ERR
systemctl stop cyberlab-ml
install -m644 "$src/ml/response_ai.py" "$src/ml/response_control.py" "$app/"
install -m644 "$b/stage/index.html" "$b/stage/server.py" "$app/"
printf '0.6.5.1.2\n' > "$app/VERSION"
systemctl start cyberlab-ml; sleep 3; systemctl is-active --quiet cyberlab-ml
[[ $(curl -s --max-time 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:18082/api/response/control) == 401 ]]
trap - ERR
ROOT
