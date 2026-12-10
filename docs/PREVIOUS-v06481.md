# CyberLab v0.6.4.8.1 — AI File Investigation (Preview)
Yêu cầu SOC 0.6.4.8 đã hoạt động, Python3, Cargo, sudo, curl, systemd. Không cài mới daemon. Engine giữ version 0.6.4.8 để tương thích reputation. Source Rust được giữ lại; installer không thay binary đang chạy.

## Cài đặt
Giải nén ZIP, cd cyberlab-v06481-source. Chạy bằng pi3: `bash build.sh` (manifest, Python tests, Cargo test/build); `bash install.sh --check` thêm validate DPI binary hiện hành. `bash install.sh --apply` bao gồm build; xác nhận YES khi tất cả job capture/ML/LLM đã dừng và continuous learning đã tạm ngưng. Backup tại /var/backups/cyberlab-file-ai-*. Chỉ restart cyberlab-ml. Nếu anchor khác, dừng trước deployment. Không chạy cả installer bằng sudo.

## Test
`bash check-services.sh` kiểm tra từng unit và HTTP; CHECK có thể là unit tùy chọn/chưa cài. `cat /opt/cyberlab-ml/VERSION` phải là 0.6.4.8.1. SSH tunnel từ máy quản trị: `ssh -N -L 18082:127.0.0.1:18082 pi3@192.168.2.98`. Mở localhost:18082, Ctrl+F5, nhập admin token. Chọn PCAP 8 MiB, Analyze file transfers, kiểm tra SHA-256 ca2995687960a2d3f05983a29f2d470d8a879d5cdba76fe23711319e60d7e903. Assess file reputation; chọn backend/model/server trong AI Analyst; Investigate assessed session; Refresh AI result đến done. Không có assessment phải trả 422; LLM busy trả 409; viewer bị từ chối. Kiểm tra output không suy diễn danh tính. Test không cần malware. API status không token phải 401. AI chỉ lấy tối đa 64 dòng từ 200 assessment gần nhất, không gửi hash, label, session, IP, payload. Kết quả RAM, mất khi restart. Không tự tạo case hoặc gán thiết bị.

## Services hiện có (không cài lại)
- rust-ids: capture IDS; cyberlab-dashboard: 18080; cyberlab-admin: 18081; cyberlab-ml: SOC 18082, AI file worker.
- cyberlab-packet: broker PCAP; cyberlab-access: broker firewall; cyberlab-firewall và cyberlab-network: oneshot; hostapd: AP; dnsmasq: DHCP/DNS; secure-dns: 15353; k3s: Kubernetes.
- `systemctl list-unit-files --type=service` xem unit đã cài; `systemctl status cyberlab-ml --no-pager`; `sudo journalctl -u cyberlab-ml -n 100 --no-pager`; `sudo ss -lntup`; `sudo nft list table inet cyberlab` chỉ đọc; `sudo k3s kubectl get nodes` nếu k3s có cài. Không restart firewall/k3s để sửa lỗi AI. rust-file-intel, rust-dpi, rust-stream là binary gọi theo yêu cầu, không phải service riêng.
- Kiểm tra Jellyfin từ LAN qua gateway đã cấu hình, và SSH trực tiếp theo route/policy đã cấp. Không tự sửa rule.

## Rollback
Chọn đúng thư mục backup được in lúc cài, gán B=/var/backups/cyberlab-file-ai-...; khi jobs idle: `sudo systemctl stop cyberlab-ml`; `sudo cp -a "$B/server.py" "$B/index.html" "$B/VERSION" /opt/cyberlab-ml/`; `sudo rm -f /opt/cyberlab-ml/file_investigation.py`; `sudo systemctl start cyberlab-ml`. Kiểm tra version và HTTP. Không xóa database.

## Giới hạn
Preview incremental, không phải full repository. Python tests kiểm tra metadata, chưa kiểm thử inference thực tế, Rust compile, Pi deployment, authenticated API hoặc browser. Không có device correlation, case integration, persistent AI history. Local verdict không chứng minh malware. HTTP range/multipart hash không nhất thiết là whole-file hash. Remote backend chỉ theo registry hiện có; metadata có thể rời Pi nếu chọn remote. Rollback best effort.
