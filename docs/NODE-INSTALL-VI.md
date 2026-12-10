# v0.5.7.4 — Distributed AI Node Agent (preview)

Đọc INSTALL-VI.md để cài toàn bộ IDS, mạng, ML, Ollama và llama.cpp từ đầu. Tài liệu đó giữ nguyên hướng dẫn v0.5.7.3; áp dụng phần dưới sau khi hoàn tất. Không thay đổi firewall/K3s.

## 1. AI Node Linux
Cài Rust stable và build-essential bằng phương thức tin cậy của hệ điều hành. Giải nén ZIP trên máy AI, build bằng user thường:

```sh
cd node-agent
cargo test
cargo build --release
sudo install -m755 target/release/cyberlab-node-agent /usr/local/bin/
cd ..
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin cyberlab-node
sudo install -d -m750 -o root -g cyberlab-node /etc/cyberlab-node
sudo sh -c 'umask 077; set -C; openssl rand -hex 32 > /etc/cyberlab-node/token'
sudo chgrp cyberlab-node /etc/cyberlab-node/token
sudo chmod 640 /etc/cyberlab-node/token
sudo install -m644 services/cyberlab-node-agent.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now cyberlab-node-agent
sudo systemctl status cyberlab-node-agent --no-pager
curl -i http://127.0.0.1:18190/v1/metrics
```

Lệnh curl cuối phải trả 401. Nếu user đã tồn tại bỏ qua useradd. Không ghi đè token hiện có. Chuyển token bằng kênh quản trị tin cậy, không gửi vào chat. Kiểm tra API có token bằng Python chạy với quyền đọc token:

```sh
sudo python3 - <<'PY'
import urllib.request
from pathlib import Path
key=Path('/etc/cyberlab-node/token').read_text().strip()
r=urllib.request.Request('http://127.0.0.1:18190/v1/metrics',headers={'Authorization':'Bearer '+key})
print(urllib.request.urlopen(r).read().decode())
PY
```

## 2. Raspberry Pi: tunnel
Ví dụ AI node 192.168.2.100, thay username/IP thực tế. Kiểm tra port 18191 còn trống. Chạy trên Pi:

```sh
ssh -NT -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -L 127.0.0.1:18191:127.0.0.1:18190 llmuser@192.168.2.100
```

Nếu dùng service tunnel sẵn có, bổ sung forwarding này vào ExecStart hiện tại (giữ tất cả forwarding cũ); nếu key có permitopen thì bổ sung 127.0.0.1:18190 vào authorized_keys tương ứng. Không mở port agent ra LAN. Mỗi node dùng local port khác nhau. Xem INSTALL-VI.md để cấu hình tunnel tự khởi động.

## 3. Registry và nâng cấp ML
Trên Pi, chạy từ thư mục giải nén. Chờ mọi job hoàn tất.

```sh
/opt/cyberlab-ml/.venv/bin/python -m unittest discover -v
sudo systemctl stop cyberlab-ml
STAMP=$(date +%Y%m%d-%H%M%S)
sudo cp -a /opt/cyberlab-ml /opt/cyberlab-ml.bak-$STAMP
sudo cp -a /var/lib/cyberlab-ml /var/lib/cyberlab-ml.bak-$STAMP
sudo install -m644 nodes.py server.py index.html /opt/cyberlab-ml/
sudo install -o root -g cyberlab-ml -m640 ai-nodes.example.json /etc/cyberlab/ai-nodes.json
sudoedit /etc/cyberlab/ai-nodes.json
```

Chỉ chạy install registry nếu chưa có file. Thay placeholder bằng token hex của node. Tối đa 16 node, ID độc lập với LLM server registry. Không dùng URL remote trực tiếp, chỉ loopback qua SSH.

```sh
sudo systemctl start cyberlab-ml
sudo journalctl -u cyberlab-ml -n 30 --no-pager
```

Mở Dashboard qua tunnel quản trị 18082, Ctrl+F5, nhập token và chọn Refresh node metrics. Poll nền mỗi 15 giây sau khi vòng trước kết thúc, tối đa 4 request đồng thời; API chỉ đọc cache. Agent lấy mẫu mỗi 5 giây. CPU đầu tiên có thể null. Latency là thời gian HTTP poll, không phải inference. Dữ liệu là snapshot JSON, không lưu lịch sử. Node unreachable không đồng nghĩa LLM offline. GPU null: chưa triển khai GPU/NVIDIA, backend health riêng vẫn dùng chức năng v0.5.7.3. Không có điều khiển node từ xa.

## 4. Kiểm tra và rollback
Kiểm tra agent status, journal, tunnel, registry token và dashboard. Dừng agent thử, chờ vòng poll, xác nhận unreachable rồi start lại. Kiểm tra IDS và K3s không bị ảnh hưởng. Nếu lỗi ML, stop service, khôi phục ba file từ backup (nodes.py có thể bỏ), start service. Không khôi phục DB cũ nếu không cần. Agent có thể disable --now độc lập.

## 5. Giới hạn kiểm thử
20 Python tests pass trong môi trường phát triển, JS syntax pass. Rust toolchain không có trong môi trường tạo gói nên chưa build/test agent; cần build trên AI Node trước khi cài. Chưa kiểm thử end-to-end hoặc trình duyệt. GPU, VRAM, backend health tích hợp và inference metrics theo node chưa hoàn thành. Linux only.
