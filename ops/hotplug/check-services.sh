#!/bin/bash
ip -br addr
iw dev
lsusb -t
for s in cyberlab-radio-recovery.timer cyberlab-radio-map cyberlab-network cyberlab-firewall hostapd dnsmasq rust-ids; do printf '%s: ' "$s"; systemctl is-active "$s"; done
journalctl -u cyberlab-radio-recovery.service -b -n 30 --no-pager
