# CyberLab 0.6.4.5.2 — Gateway Forwarding Manager (preview)

Chỉ publish IPv4 LAN eth0 192.168.2.98 → CyberLab wlan0. TCP/UDP, port gateway 8000–8999 trừ 8081/8088; tối đa 16 mapping root duyệt. Không tự bật mapping. Admin SOC bật/tắt permanent. Không có temporary/renew trong bản này. Không có SNAT; Jellyfin cần route trả về qua Pi. Không mở port WAN.

## Trước deploy
- Kiểm tra `sudo nft -a list ruleset`, `sudo iptables -t nat -S`, `sudo k3s kubectl get svc -A`, `sudo k3s kubectl get pods -A -o yaml` (hostPort). Xác nhận không có NAT/socket conflict cho port định publish. Không chỉ dựa vào grep 8096 (rule có thể dùng range/map). Không gửi token/secret. Không deploy nếu không chắc.
- Nếu đã thử gateway_dnat thủ công, rollback đúng các rule thử nghiệm trước. Không xóa Local Access hotfix.
- Đợi job/capture kết thúc, tắt scheduler. Kiểm tra access broker đang chạy. Broker restart sẽ khôi phục permanent access từ state cũ, audit RAM mất; temporary sets không bị flush bởi script. Không reload firewall.
- `bash deploy-gateway.sh --check` rồi `sudo bash deploy-gateway.sh --apply --idle-confirmed`.
- Root duyệt policy sau khi kiểm tra conflict: `sudo install -o root -g root -m 600 gateway-publish.example.json /etc/cyberlab/gateway-publish.json` (chỉ nếu file chưa tồn tại). Sửa source thành /32 nếu chỉ muốn một client. Không sửa policy khi mapping đang bật; disable trước.
- Ctrl+F5, Network Access Manager → Gateway Service Publishing → Refresh mappings → chọn jellyfin → Enable permanent. Từ máy LAN thử `curl -I --max-time 10 http://192.168.2.98:8096`. Kiểm tra `sudo nft -a list table inet cyberlab | grep cl-publish:`. Kiểm tra isolation và K3s trước/sau.

## Persistence
State `/var/lib/cyberlab-access/gateway-publish.json`; broker restore khi khởi động, không tự mở nếu chưa có state. Nếu restore lỗi, xem journal; không có guarantee fail-closed nếu firewall thay đổi ngoài broker. Counter reset khi rebuild mapping. Audit journal `sudo journalctl -u cyberlab-access`. NAT conntrack cũ có thể tồn tại sau disable; rule forward managed bị xóa, direct access grants độc lập có thể vẫn cho phép. Không tự xóa conntrack toàn hệ thống.

Local Access hotfix đã chạy chỉ là runtime. Tùy chọn tạo cấu hình persistent (không reload): `sudo python3 persist-local.py /etc/cyberlab/gateway.nft > /tmp/gateway.local.nft`; kiểm tra diff, backup file gốc, kiểm tra `{ printf 'delete table inet cyberlab\n'; cat /tmp/gateway.local.nft; } | sudo nft -c -f -`; sau khi xác nhận mới `sudo install -m644 /tmp/gateway.local.nft /etc/cyberlab/gateway.nft`. Không chạy wrapper/reload lúc đang có access grants. Lần reboot/reload có kế hoạch mới áp dụng file này.

## Rollback
Disable mọi mapping từ UI trước. `sudo bash deploy-gateway.sh --rollback /var/backups/cyberlab-gateway-XXXXXXXX`. Không xóa policy/state/local hotfix tự động. Nếu disable lỗi, không rollback mù; kiểm tra nft và journal. Không flush toàn ruleset.

## Giới hạn
Chưa chạy nft thực tế trong môi trường build (không có nft), chưa kiểm thử Pi/browser/DNAT. Socket check chỉ là snapshot; NAT conflict cần root kiểm tra thủ công, cả khi reboot hoặc thay đổi K3s. Không có kiểm tra health đích, active connection count, temporary forwarding, device inventory selector, audit SQLite. IP source không phải xác thực danh tính. HTTP Jellyfin không mã hóa. Không mở router WAN. Đây là preview cần kiểm thử thực tế trước khi dùng lâu dài.
