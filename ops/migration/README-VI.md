# CyberLab AWUS036ACM migration — preview
Chỉ dành cho Pi 5 với MAC và Netplan profile đã cung cấp. SSH qua eth0, có console dự phòng. Không chạy khi packet capture đang hoạt động. Backup riêng cấu hình; không sửa nftables, K3s hoặc database. Giữ SSID NW, WPA2, gateway, channel 11, HT20. WiFi WN bị vô hiệu hóa bằng cách bỏ riêng YAML đã kiểm tra chỉ chứa WN. Cả hai radio unmanaged. Hai .link đặt tên trung gian riêng, service đổi USB thành wlan0 sau khi xác minh MAC. Guard chặn network/hostapd/dnsmasq/IDS nếu sai adapter. Không bảo đảm mapping trên mọi boot hoặc hotplug; nếu lỗi dùng Ethernet/console rollback. Không rút USB khi đang vận hành.

1. `sha256sum -c MANIFEST.sha256`
2. `sudo bash migrate.sh --apply` (kiểm tra và staging, không restart live; cần Python PyYAML). Nếu bất kỳ lệnh nào lỗi, không reboot, chạy rollback theo đường dẫn backup in ra.
3. `sudo reboot` (gián đoạn toàn bộ Pi, kể cả K3s). Sau boot `bash check-services.sh`.
4. Kiểm tra client NW nhận DHCP, DNS, Internet; LAN/K3s bị chặn theo policy trừ ngoại lệ đã cấp; kiểm tra Jellyfin/SMB và capture_stats mới. Không coi service active là bằng chứng isolation.
5. Rollback: `sudo bash /var/backups/cyberlab-radio-<timestamp>/rollback.sh /var/backups/cyberlab-radio-<timestamp>` rồi reboot. Có thể rút USB trước reboot rollback để tránh tên tranh chấp.

Giới hạn: chỉ kiểm tra cú pháp Bash và archive ở môi trường đóng gói. Chưa test Pi, udev/systemd ordering, Netplan generate, hostapd hoặc reboot. netplan generate thay đổi file generated nhưng không apply live. Không tự reboot hoặc tự rollback. Reboot có thể làm mất temporary nft grants. Không thay đổi permanent policy. Kiểm tra các service khác sử dụng wlan0 sau boot. Nếu boot mapping thất bại, xem journalctl -b -u cyberlab-radio-map -u cyberlab-network. Không chạy udev trigger hoặc netplan apply để thử trên hệ thống live.
