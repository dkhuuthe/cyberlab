# v0651252 — Guided SOC & Investigation Storage
Yêu cầu v0651251 nguyên bản. `bash install.sh --check`, dừng continuous learning, đợi jobs idle, `sudo bash install.sh --upgrade`, `sudo bash check-services.sh`. Kiểm tra checksum cả SOC và Rule Manager; không bỏ qua mismatch. Rollback dùng backup được in ra. Không xóa database khi rollback.

## Quy trình
Mở SOC 18082 qua SSH tunnel. Guided SOC là trang mặc định. Connect bằng ML token, tải Risk và Cases, chọn device/case, dùng các nút chuyển trang. Refresh dữ liệu tại module đích; chọn lại nếu danh sách thay đổi. Tạo case từ incident hiện tại, chạy AI, liên kết report thủ công, xem graph/timeline. Rule Manager 18081 dùng token riêng: Load rules, thêm mẫu disabled hoặc sửa JSON, Validate, bật enabled nếu phù hợp, Validate lại, Publish, kiểm tra rule_stats và alerts. Rollback theo revision audit. Không tự động chặn mạng. Response chỉ advisory; ghi note và xác minh trước khi đóng case.

## Storage
Unified Security/DPI store: cleanup terminal unlinked reports khi >=500 hoặc used pages >=85%, tối đa 16 batches 10 rows; giữ running và linked. Không đảm bảo đủ chỗ cho finish nếu DB tăng đột biến. Các DB khác không đổi retention. Storage endpoint chỉ báo allocated/used/WAL, không phải integrity check. Export tối đa 100 links/8 MiB bundle; hash SHA-256 của chuỗi bundle_json UTF-8, không phải chữ ký. Export có dữ liệu nhạy cảm, giữ cục bộ. Missing report được đánh dấu unavailable. Không có snapshot transaction xuyên DB.

## Giới hạn
Chưa hoàn thiện lifecycle File/Response; chưa bảo vệ retention xuyên DB; UI điều hướng và truyền context, không tự động thực thi workflow; chưa test browser/Pi/LLM thật. Rule editor vẫn dùng JSON và mẫu thêm mới, không phải form đầy đủ cho mọi trường.
