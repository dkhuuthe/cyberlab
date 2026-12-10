# v0.6.4.8.3 — Advanced Dashboard & Unified Task Center

## Cài đặt
Yêu cầu SOC runtime 0.6.4.8.2 (hotfix build 0.6.4.8.2.1 không đổi runtime). Chạy bằng user thường. Nếu thiếu venv: `sudo apt install python3-venv`.

```
bash build.sh --python-only
bash install.sh --check
bash install.sh --upgrade
bash check-services.sh
```
Build tự tạo `.venv-build`, cài requirements và chạy pip check. Production venv không bị sửa. `bash build.sh` build thêm Rust. Upgrade chỉ patch SOC, không cài binary Rust hoặc firewall. Tạm dừng continuous learning, kết thúc capture/training/AI trước khi xác nhận YES. Nếu patch không khớp, dừng; không ép ghi đè.

## Sử dụng
SSH tunnel: `ssh -N -L 18082:127.0.0.1:18082 pi3@192.168.2.98`. Mở http://localhost:18082, Ctrl+F5, nhập token hiện có. Sidebar chọn trang; Task Center mặc định. Filter All/Active/Issues; refresh mỗi 5 giây khi tab hiện, timeout HTTP 8 giây. Timeout không hủy job. Lịch sử thay đổi trạng thái tối đa 30 dòng trong tab, không lưu sau reload. Capture hiển thị phiên đang chạy hoặc phiên gần nhất; viewer không thấy capture/file/payload AI. Không có phần trăm tiến độ giả.

AI Security Analyst: chọn server/backend/model. AI connection & investigation history: Check LLM models & AI host; discovery không chứng minh inference. Distributed AI Nodes: xem timestamps và trạng thái agent độc lập. Chạy AI File Investigation để test inference thực tế. Các bảng cũ giữ chức năng và vùng scroll, không tự phân trang tất cả.

## Kiểm thử
1. `cat /opt/cyberlab-ml/VERSION` => 0.6.4.8.3.
2. `curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18082/api/tasks` => 401.
3. Admin: start capture hợp lệ, chuyển trang Task Center, thấy running rồi done; viewer không thấy capture. Chạy export/train/AI tương tự. Thử token sai và backend offline; không được hiển thị trạng thái thành công giả.
4. Kiểm tra LLM discovery, AI host timestamps, file investigation history và case link cũ.
5. `bash check-services.sh`; `systemctl --failed`; `sudo journalctl -u cyberlab-ml -n 100 --no-pager`.
6. Kiểm tra Gateway Jellyfin từ LAN nếu mapping bật, Network Access theo policy và route hiện có, `sudo k3s kubectl get nodes`.

## Services và rollback
Chỉ cyberlab-ml restart. rust-ids, cyberlab-dashboard, cyberlab-admin, cyberlab-packet, cyberlab-access, cyberlab-firewall, cyberlab-network, hostapd, dnsmasq, secure-dns, k3s không bị sửa. Không có daemon/port mới. `systemctl status cyberlab-ml --no-pager`; `systemctl cat cyberlab-ml`; `sudo journalctl -u cyberlab-ml -f`. Backup đường dẫn được in khi install. `bash rollback.sh /var/backups/cyberlab-v06483-XXXXXXXX` với tên thực tế, jobs idle. Giữ database và cấu hình.

## Giới hạn
Không có scheduler mới, cancellation tập trung, inference probe riêng, persistent task events hoặc fresh install. HTTP server cũ single-threaded; polling có thể timeout khi server bận. Chỉ kiểm tra metadata từ API hiện có. Không tự động block hoặc sửa mạng.
