# AWUS036ACM Hotplug Recovery v1.1 (preview)
Yêu cầu migration v1.0 đã cài. SSH qua Ethernet, dừng packet capture trước khi cài. Không reboot.
- `bash install.sh --check` kiểm tra manifest và unit test mô phỏng.
- `sudo bash install.sh --apply` kiểm tra MAC/driver/USB ID, firewall, cấu hình v1.0 rồi bật timer.
- `sudo bash check-services.sh` kiểm tra trạng thái.
Timer chạy sau boot 90 giây, sau mỗi lần chạy 60 giây. Không dùng udev trigger để tránh race đổi tên; systemd chỉ chạy một instance. Không có retry exponential, không có SOC API. Log qua journal. Không restart firewall trực tiếp; guard kiểm tra cấu trúc chain, không chứng minh isolation. Nếu firewall bị dừng đồng thời, dependency hiện có có thể khởi động lại firewall; không thao tác firewall trong recovery.
Trong maintenance, tắt timer bằng `sudo systemctl stop cyberlab-radio-recovery.timer`, đợi recovery service không còn activating trước khi dừng AP hoặc sửa cấu hình. Bật lại bằng `sudo systemctl start cyberlab-radio-recovery.timer`.
Kiểm thử hotplug trong maintenance window: rút USB, kiểm tra AP dừng; cắm lại đúng adapter, chờ tối đa vài phút, kiểm tra wlan0/AP, client DHCP/DNS/Internet, IDS capture, SMB khi server online, isolation. Không thử nếu đang có capture hoặc công việc cần mạng NW. Không thay đổi K3s.
Rollback: `sudo bash rollback.sh` chỉ xóa file bổ sung v1.1, giữ mapping v1.0; không khôi phục trạng thái service đã thay đổi. Không chạy rollback nếu chưa cài v1.1. Không sửa file bổ sung bằng tay. Nếu recovery lỗi, xem journal và khôi phục thủ công.
Giới hạn: chưa kiểm thử systemd/udev thật trên Pi; không xử lý lỗi vật lý USB, không tự chuyển sang WiFi tích hợp. Timer có thể phục hồi service bị dừng có chủ ý nếu chưa tắt timer. Kiểm tra USB speed bằng lsusb -t. Không tự restart packet broker; phiên capture cũ không được khôi phục.
