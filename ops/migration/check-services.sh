#!/bin/bash
set -euo pipefail
sudo /usr/local/sbin/cyberlab-radio-map --guard
ip -br addr
ip route
 iw dev
for s in cyberlab-network hostapd dnsmasq rust-ids cyberlab-firewall cyberlab-packet cyberlab-access; do systemctl is-active "$s"; done
sudo nft list table inet cyberlab
