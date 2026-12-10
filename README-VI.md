# CyberLab 0.6.5.1.1.1
Xem docs/HOTFIX-V065111-VI.md.
# CyberLab 0.6.5 Preview
Nâng cấp từ runtime 0.6.4.9: `bash install.sh --check`, `bash install.sh --upgrade`. Chạy bằng user thường. Dừng tác vụ và continuous learning trước khi xác nhận YES. Chỉ restart cyberlab-ml.
Incident Response: tạo case trong Incident Management, nhập case ID, Propose review, nhập note rồi approve/reject; verify ghi nhận kiểm tra thủ công. Không thực thi mạng, không gọi LLM mới. Viewer đọc, admin ghi. SQLite giới hạn 500 proposals, hiển thị 100 mới nhất và 100 audit. Không có xóa tự động.
Rollback: `bash rollback.sh /var/backups/cyberlab-v065-XXXXXXXX`. Database giữ nguyên. Không đổi SMB, firewall, Rust.

## 0.6.5.1
Xem docs/RESPONSE-V0651-VI.md trước khi nâng cấp. Các hướng dẫn phiên bản cũ bên trên chỉ dùng tham khảo.

## v0.6.5.1.1
Xem docs/RESPONSE-V06511-VI.md.

## 0.6.5.1.2
Xem docs/RESPONSE-V06512-VI.md. Nâng cấp từ 0.6.5.1.1.1.

## v0.6.5.1.2.4.4
Upgrade existing v0.6.5.1.2.4.3: see [upgrade guide](docs/UPGRADE-V0651244-VI.md). No Rust rebuild required.

## v0651245
Xem [hướng dẫn nâng cấp](docs/UPGRADE-V0651245-VI.md). Chỉ restart SOC; không rebuild Rust.

Bản preview mới: v0.6.5.1.2.4.6. Xem docs/UPGRADE-V0651246-VI.md.

Phiên bản v0.6.5.1.2.4.8: xem docs/UPGRADE-V0651247-VI.md.

Bản mới v0651250: docs/UPGRADE-V0651250-VI.md
