# Nâng cấp v0.6.5.1.2.4.3

1. Dùng SSH qua eth0. Dừng/chờ tất cả ML, AI jobs, tạm dừng continuous learning. Không cần dừng AP.
2. `bash install.sh --check` kiểm tra manifest và 9 test WiFi.
3. `bash wifi-agent/build.sh` bằng user thường. Nếu lỗi Rust, dừng và gửi log. Không bỏ checksum.
4. `sudo bash install.sh --upgrade` chỉ dành cho SOC v0651242 đúng checksum. Installer backup UI, WiFi module, binary; restart SOC và WiFi timer, kiểm tra snapshot native và HTTP 401. Nếu không khớp checksum, không ghi đè. Backup path được in ra.
5. `sudo cat /var/lib/cyberlab-wifi/snapshot.json`; `systemctl list-timers --all | grep cyberlab-wifi`; `sudo journalctl -u cyberlab-wifi.service -b -n 30`.
6. SSH tunnel port 18082, mở Live Monitor — IDS, Ctrl+F5. WiFi panel nằm trong Live Monitor, không còn menu riêng. Graph gồm RSSI, bitrate, traffic, retry, station count, channel busy và noise. Null nghĩa là không có dữ liệu. Channel busy = delta busy / delta total * 100, chỉ cùng frequency và mẫu cách nhau <=60s; counter reset bị loại nếu delta không hợp lệ. Không phải phép đo toàn băng tần.
7. Rollback: `sudo bash rollback.sh /var/backups/cyberlab-v0651243-...` (đường dẫn thật). Không xóa database.

Giữ nguyên firewall, K3s, AP, DHCP, IDS, access policy, storage và hotplug. Không quét kênh. Agent giữ CAP_NET_ADMIN để đọc nl80211. Driver có thể không cung cấp survey/noise. Không tự fallback iw; rollback nếu native query không hoạt động. Chưa test Rust hoặc Pi thật. History giữ giới hạn 1000 mẫu/API và 10000 mẫu/7 ngày. Source tổng hợp không phải fresh install tự động. Các tài liệu release cũ chỉ là lịch sử. VERSION ở root là release source, VERSION của SOC cài đặt không đổi để giữ tương thích hotfix cũ.

## GitHub
Tạo repository private trước, kiểm tra MAC/IP mẫu và các file cấu hình, chọn license. `git init`, `git add .`, `git commit -m "CyberLab v0.6.5.1.2.4.3 preview"`, `git branch -M main`, `git remote add origin <URL repository>`, `git push -u origin main`. Không commit token, log, PCAP, database, model hay dữ liệu khách hàng. CI chỉ build/test, không deploy.
