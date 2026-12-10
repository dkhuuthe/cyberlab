# CyberLab v0.5.7.3 — Cài đặt và vận hành

## 1. Kiến trúc và điều kiện
Pi Debian/Ubuntu, eth0 upstream (ví dụ 192.168.2.98), wlan0 AP 192.168.50.1/24. Máy AI nằm trên mạng quản trị hoặc VPN, không nằm trong AP. Các IP, username và tên interface là ví dụ. Kiểm tra `ip -br a`, `ip route`, `free -h`, `sudo ss -lntup` trước khi cài. Không flush nftables/iptables, không đổi FORWARD policy hoặc tắt IP forwarding trên K3s. Không thử malware thật trên host chia sẻ. Cài từng phần, kiểm tra trước khi tiếp tục.

## 2. Nâng cấp hệ thống đang chạy (khuyến nghị)
Giải nén ZIP, cd vào thư mục chứa server.py. Chờ mọi job hoàn tất.
```sh
/opt/cyberlab-ml/.venv/bin/python -m unittest discover -v
sudo systemctl stop cyberlab-ml
STAMP=$(date +%Y%m%d-%H%M%S)
sudo cp -a /opt/cyberlab-ml /opt/cyberlab-ml.bak-$STAMP
sudo cp -a /var/lib/cyberlab-ml /var/lib/cyberlab-ml.bak-$STAMP
sudo install -m644 distributed.py manager.py analyst.py server.py index.html /opt/cyberlab-ml/
sudo systemctl start cyberlab-ml
sudo journalctl -u cyberlab-ml -n 40 --no-pager
```
Giữ nguyên key, token, venv, dữ liệu, unit và drop-in. Rollback: dừng ML, chép lại các file app từ backup tương ứng, khởi động lại; không xóa state. Nếu đang dùng phiên bản trước 0.5.7.2, cài toàn bộ Python modules thay vì chỉ năm file.

## 3. Cài mới nền tảng Rust
Gói platform-v051 đi kèm trong thư mục platform. Cài Rust stable qua rustup chính thức (https://rustup.rs), build bằng user thường. `sudo apt install build-essential pkg-config libssl-dev acl unzip python3 python3-venv dnsutils jq hostapd dnsmasq nftables iw rfkill openssh-client` (trên host hiện hữu kiểm tra dịch vụ DNS/DHCP trước khi cài; không thay thế cấu hình đang dùng).
```sh
unzip platform/cyberlab-platform-v051.zip
cd cyberlab-platform-v051
# sửa typo nếu có trong bản nguồn cũ
sed -i 's/d\.inbound_byte,/d.inbound_bytes,/g' ids/src/behavior.rs
cargo check --workspace --all-features -j 1
cargo test --workspace --all-features -j 1
cargo build --release --workspace --all-features -j 1
```
Chỉ tiếp tục nếu build/test thành công. Cài ba binary `sudo install -m755 target/release/{rust-ids,secure-dns,cyberlab-dashboard} /usr/local/bin/` trên host mới; host đang chạy phải backup và dừng service tương ứng trước khi thay. Xem tài liệu platform/ và hướng dẫn mạng kèm theo; không chạy mù các lệnh firewall cũ trên K3s.

## 4. Gateway/AP và DNS
Trên host đã cấu hình, giữ nguyên cyberlab-firewall, cyberlab-network, hostapd, dnsmasq. Với cài mới cần cấu hình riêng wlan0 không do NetworkManager quản lý, địa chỉ 192.168.50.1/24, hostapd WPA2 CCMP ap_isolate=1, country_code theo quốc gia thực tế, mật khẩu mạnh. DHCP 192.168.50.10–200, router và DNS 192.168.50.1. Dnsmasq chỉ bind wlan0, `no-resolv`, `server=127.0.0.1#15353`. Không dùng chung cấu hình với DNS của host khác. Firewall riêng inet cyberlab: chặn IPv6 từ AP, spoofing, truy cập host trừ DHCP/DNS, mạng private/quản trị và pod/service CIDR, chỉ forward public IPv4 qua eth0 và established return; masquerade AP qua eth0. Phải kiểm tra cả địa chỉ public của host và các chain K3s. Đây là yêu cầu thiết kế, không phải ruleset đã được chứng minh trên mọi host. Tham khảo tài liệu mạng đi kèm; không bật AP trước khi firewall đã được kiểm tra. Không mở port LLM vào AP.

## 5. Các systemd services
Tạo system user riêng (ví dụ `sudo useradd --system --no-create-home --shell /usr/sbin/nologin rustids`; kiểm tra `id` trước). Các mẫu unit ở services/ cho IDS và Secure DNS; dashboard/admin có unit trong platform. Kiểm tra paths, users, rule file, network dependencies trước khi `sudo install -m644 ... /etc/systemd/system/` và `sudo systemctl daemon-reload`. Secure DNS dùng user secure-dns, loopback 15353, DoT. Kiểm tra `dig @127.0.0.1 -p 15353 example.com A` và `+tcp`. IDS dùng CAP_NET_RAW, working dir /var/log/rust-ids, IDS_CAPTURE=ring. Rule Manager tùy chọn: xem admin/ trong platform, tạo user cyberlab-admin, token file và rules path như phần 6. Dashboard user cyberlab-dashboard, StateDirectory riêng, loopback 18080. Sau khi IDS tạo log, cấp ACL đọc cho dashboard và ML (không cấp write). Không cấp quyền đọc baseline hoặc token cho dashboard.

## 6. Rule Manager
Tạo user cyberlab-admin; `sudo install -d -m755 /opt/cyberlab-admin`; cài admin/manager.py và index.html. Tạo /var/lib/cyberlab-admin owner cyberlab-admin mode750; chép rules/lab.json vào rules.json owner cyberlab-admin mode644, `sudo setfacl -m u:rustids:rx /var/lib/cyberlab-admin`. Tạo /etc/cyberlab/admin-tokens.json theo mẫu token ở phần 7 (đổi user/path). Kiểm tra `rust-ids --validate-rules /var/lib/cyberlab-admin/rules.json`. IDS drop-in Environment=IDS_RULES=/var/lib/cyberlab-admin/rules.json. Cài unit admin/cyberlab-admin.service, daemon-reload, enable --now. Chỉ truy cập qua SSH port 18081. Không dùng chung token ML.

## 7. ML service cài mới
Từ thư mục ML ZIP:
```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin cyberlab-ml
sudo install -d -m755 /opt/cyberlab-ml /etc/cyberlab
sudo install -m644 *.py index.html requirements.txt /opt/cyberlab-ml/
sudo python3 -m venv /opt/cyberlab-ml/.venv
sudo /opt/cyberlab-ml/.venv/bin/pip install -r /opt/cyberlab-ml/requirements.txt
sudo python3 - <<'PY'
import json,secrets,os
p='/etc/cyberlab/ml-tokens.json'
fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o640)
with os.fdopen(fd,'w') as f:json.dump({k:secrets.token_hex(32) for k in ('admin','viewer')},f)
PY
sudo chown root:cyberlab-ml /etc/cyberlab/ml-tokens.json
sudo setfacl -m u:cyberlab-ml:rx /var/log/rust-ids
sudo find /var/log/rust-ids -maxdepth 1 -type f \( -name behavior.jsonl -o -name alerts.jsonl -o -name tls.jsonl \) -exec setfacl -m u:cyberlab-ml:r {} +
sudo install -m644 cyberlab-ml.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now cyberlab-ml
```
Nếu user/token đã tồn tại, bỏ qua tạo mới; không ghi đè. Python 3.11+ và wheel scikit-learn tương thích ARM64 cần kiểm tra. Cấp ACL lại sau rotation. Dashboard IDS: tương tự directory rx và file *.jsonl r cho cyberlab-dashboard. SSH từ máy quản trị: `ssh -NT -L 18080:127.0.0.1:18080 -L 18081:127.0.0.1:18081 -L 18082:127.0.0.1:18082 pi3@192.168.2.98`. Mở http://127.0.0.1:18082, nhập token đọc tại máy quản trị an toàn. Export 168h, kiểm tra readiness (100 train, 20 test), train IF, activate. Không hạ ngưỡng để ép training. Rule-based analyst chạy không cần LLM.

## 8. AI server riêng
Ollama: cài từ https://ollama.com/download/linux trên máy AI; dùng unit nhà cung cấp, drop-in `Environment=OLLAMA_HOST=127.0.0.1:11434`, daemon-reload/restart ollama, `ollama pull qwen2.5:1.5b`, `curl http://127.0.0.1:11434/api/tags`. Chỉ chọn model local, không cloud. llama.cpp: `git clone https://github.com/ggml-org/llama.cpp.git`, `cmake -S llama.cpp -B llama.cpp/build -DCMAKE_BUILD_TYPE=Release`, `cmake --build llama.cpp/build --target llama-server -j2`. Cài binary và thư viện runtime tương thích; tạo user llama, thư mục /srv/llm/models chứa GGUF đáng tin cậy, read-only với user llama. Kiểm tra `llama-server --help` có models-dir/models-max; dùng mẫu services/llama-server.service hoặc single model `llama-server -m /srv/llm/models/model.gguf --host 127.0.0.1 --port 8080 -c 4096 -t 2`. GPU flags phụ thuộc build. Test `/v1/models`, router `/models`, rồi chat completions. Không expose API trực tiếp Internet. Giới hạn RAM/CPU của LLM service theo máy thực tế.

## 9. Kết nối phân tán
Khuyến nghị SSH tunnel riêng cho mỗi máy. Trên Pi, ví dụ `ssh -NT -o ExitOnForwardFailure=yes -L 127.0.0.1:18101:127.0.0.1:11434 -L 127.0.0.1:18102:127.0.0.1:8080 llmuser@192.168.2.100`. Kiểm tra host key qua kênh tin cậy; key riêng, hạn chế forwarding permitopen trên máy AI. Mẫu systemd services/cyberlab-llm-tunnel.service cần thay user/IP/key/ports. Tạo key bằng ssh-keygen, ssh-copy-id, thử BatchMode=yes trước khi enable. Máy ngoài LAN dùng VPN hoặc SSH qua đường quản trị đã xác thực. Không cần đổi firewall AP.

Tạo registry từ llm-servers.example.json, bỏ các profile chưa dùng. `sudo install -o root -g cyberlab-ml -m640 llm-servers.example.json /etc/cyberlab/llm-servers.json` (chỉ khi chưa có; sửa bằng sudoedit). URL do quản trị viên provision, không nhập từ browser. HTTP chỉ 127.0.0.1; HTTPS từ xa dùng CA tin cậy và Bearer API key nếu proxy/backend hỗ trợ. Không bỏ kiểm tra TLS; CA riêng có thể chỉ định ca_file tuyệt đối đọc được bởi service. Không đưa key vào URL. Dùng reverse proxy HTTPS đã cấu hình xác thực, firewall quản trị và cert hợp lệ; không mở endpoint cloud. Chỉ thêm máy đáng tin cậy vì evidence pseudonym được gửi đến đó. Profile fallback tùy chọn, cùng backend và cùng model ID; chỉ thử khi discovery thất bại/thiếu model, trước khi gửi evidence. Không retry inference đã gửi. Không failover lifecycle. Cấu hình riêng từng server được lưu trong state. Refresh servers → chọn server → Refresh models → Save settings → Load (nếu cần) → Generate. Restore saved settings theo server. Health check thực hiện bằng Refresh models/registry; không có polling health nền. Resource Monitor vẫn là Pi; chưa có agent GPU/VRAM từ xa.

## 10. Kiểm thử và troubleshooting
`systemctl status cyberlab-firewall cyberlab-network hostapd dnsmasq secure-dns rust-ids cyberlab-dashboard cyberlab-admin cyberlab-ml` (bỏ unit không cài). `sudo journalctl -u cyberlab-ml -n 80 --no-pager`. Kiểm tra tunnel bằng `sudo -u cyberlab-ml curl --max-time 10 http://127.0.0.1:18101/api/tags`. HTTPS lỗi: kiểm tra DNS, cert SAN, CA, thời gian, token; không dùng -k. Registry trống: kiểm tra root:cyberlab-ml 0640, JSON, endpoint. Training lỗi: readiness, manifest, timestamp và schema inbound. K3s: so sánh `kubectl get nodes` trước/sau; không sửa node offline không liên quan. Từ client AP kiểm tra public HTTPS hoạt động, router quản trị, Pi SSH/API/K3s và LLM không truy cập được; kiểm tra nft counters. Chạy test suite platform với --dns, báo cáo mới. Reboot chỉ sau khi xác nhận unit dependencies và có console phục hồi. Kiểm tra lại toàn bộ sau reboot.

Giới hạn: bản ML được kiểm thử unit/synthetic, không xác nhận Rust build, AP isolation, HTTPS thực, GPU, browser hoặc Pi. Registry do root quản lý, không có CRUD URL trên UI; không có remote monitoring agent, health polling, scheduler hoặc tự động chuyển inference đang chạy. Không có hard deadline toàn request, timeout socket 3/120s. Không tự động tải model hoặc chạy shell từ dashboard. Các tài liệu platform cũ là tham khảo lịch sử, ưu tiên cấu hình và kiểm thử ở đây.

## v0.5.7.5 — GPU & Resource Intelligence
Nâng cấp từ v0.5.7.4: trên AI Node, kiểm tra driver NVIDIA bằng `/usr/bin/nvidia-smi` hoặc AMD bằng `ls /sys/class/drm`. Không thay driver đang hoạt động. Agent NVIDIA dùng `/usr/bin/timeout` (coreutils) và truy vấn cố định, AMD đọc sysfs; không có quyền điều chỉnh GPU. Kiểm tra quyền bằng `sudo -u cyberlab-node /usr/bin/nvidia-smi`. Nếu thiếu quyền, kiểm tra nhóm thiết bị theo hệ thống, không chmod toàn bộ /dev. GPU không hỗ trợ trả danh sách rỗng hoặc null từng metric.

Trên AI Node, trong node-agent: `cargo test && cargo build --release`. Chỉ khi thành công, backup binary cũ, dừng `cyberlab-node-agent`, install binary mới vào `/usr/local/bin/`, khởi động lại service. Giữ nguyên token, unit, SSH tunnel. Xem `journalctl -u cyberlab-node-agent -n 50`. Dùng kiểm tra API có token trong NODE-INSTALL-VI.md.

Trên Pi: chạy `/opt/cyberlab-ml/.venv/bin/python -m unittest discover -v` từ thư mục giải nén. Chờ job kết thúc, dừng cyberlab-ml, backup /opt/cyberlab-ml và /var/lib/cyberlab-ml, sau đó `sudo install -m644 resources.py nodes.py server.py index.html /opt/cyberlab-ml/` và `sudo systemctl start cyberlab-ml`. Không đổi registry hoặc firewall. Mở Dashboard qua SSH quản trị, Ctrl+F5, Refresh node metrics. Nhập ID node vào History node và Show history. CPU màu xanh, RAM màu vàng; trục ngang là thứ tự mẫu, không phải thời gian đều. History tối đa 1000 mẫu trong 24h, lưu 7 ngày hoặc 100000 mẫu toàn cụm. SQLite không tự thu nhỏ file sau xóa. Recommendation chỉ dựa trên CPU/RAM, không tự chuyển inference hoặc kiểm tra model/VRAM đủ. GPU power có thể không khả dụng. Không phải phép đo năng lượng tích lũy.

Rollback: dừng service tương ứng, phục hồi binary hoặc thư mục source đã backup, khởi động lại. Không cần xóa node-history.sqlite. Rust chưa được biên dịch trong môi trường tạo gói; Python tests là synthetic, chưa kiểm tra GPU thực tế.
