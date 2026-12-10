#!/bin/bash
set -euo pipefail
guard() {
 [[ $(cat /sys/class/net/wlan0/address) == 00:c0:ca:bc:fd:79 ]]
 [[ $(basename "$(readlink -f /sys/class/net/wlan0/device/driver)") == mt76x2u ]]
}
if [[ ${1:-} == --guard ]]; then guard; exit; fi
if guard 2>/dev/null; then exit 0; fi
for ((i=0;i<30;i++)); do
 [[ -e /sys/class/net/wlanlab/address && -e /sys/class/net/wlanaux/address ]] && break
 sleep 1
done
[[ $(cat /sys/class/net/wlanaux/address) == 2c:cf:67:aa:07:0d ]]
[[ $(cat /sys/class/net/wlanlab/address) == 00:c0:ca:bc:fd:79 ]]
[[ ! -e /sys/class/net/wlan0 ]]
ip link set wlanlab down
ip link set wlanlab name wlan0
guard
