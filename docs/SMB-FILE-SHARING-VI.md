# SMB direct routing (Windows)
Trên Jellyfin Linux, cài samba, tạo tài khoản riêng mediauser và share Media trỏ tới đường dẫn thực tế. Dùng read only = yes, guest ok = no, valid users = mediauser, smb encrypt = required. Trong global: server min protocol = SMB2_02, server signing = mandatory, smb ports = 445. Kiểm tra testparm -s trước restart smbd. Cấp quyền đọc filesystem tối thiểu. Không mở SMB ra Internet.
Trên Pi thêm entry vào allowed hiện có của /etc/cyberlab/access-policy.json (không ghi đè):
```json
{"source":"192.168.2.84","destination":"192.168.50.31","protocol":"tcp","port":445}
```
Mở grant qua Network Access Manager, preset SMB 445. Windows CMD Administrator: `route -p add 192.168.50.31 mask 255.255.255.255 192.168.2.98`. PowerShell: `Test-NetConnection 192.168.50.31 -Port 445`. CMD: `net use Z: \\192.168.50.31\Media * /user:mediauser /persistent:yes`. Gỡ bằng `net use Z: /delete`. Kiểm tra Get-SmbConnection. Không tắt encryption để IDS đọc file. Không tự động sửa policy, Samba hay firewall.
