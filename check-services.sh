#!/bin/bash
set -u
fail=0
for s in rust-ids cyberlab-dashboard cyberlab-admin cyberlab-ml cyberlab-packet cyberlab-access cyberlab-firewall cyberlab-network hostapd dnsmasq secure-dns k3s; do
 if systemctl is-active --quiet "$s"; then echo "PASS $s"; else echo "CHECK $s"; fail=1; fi
done
for p in 18080 18081 18082; do curl -fsS --max-time 5 "http://127.0.0.1:$p/" >/dev/null && echo "PASS HTTP $p" || { echo "FAIL HTTP $p"; fail=1; }; done
[[ $(curl -s --max-time 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:18082/api/packet/file-threat/ai/status) == 401 ]] || fail=1
for endpoint in cases/graph investigations investigations/timeline wifi/heatmap wifi/risk-history wifi/analysis; do
 [[ $(curl -s --max-time 5 -o /dev/null -w '%{http_code}' "http://127.0.0.1:18082/api/$endpoint") == 401 ]] && echo "PASS auth guard $endpoint" || { echo "FAIL auth guard $endpoint"; fail=1; }
done
cat /opt/cyberlab-ml/VERSION
exit "$fail"
