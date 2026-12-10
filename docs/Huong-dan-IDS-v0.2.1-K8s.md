# IDS v0.2.1-K8s
## Hướng dẫn triển khai Raspberry Pi Wi-Fi Security Gateway
**Bản tham chiếu • 03/12/2026 • Ubuntu / Rust / K3s**

Tài liệu triển khai thủ công, vận hành, kiểm thử và khôi phục. Chỉ sử dụng trên thiết bị và mạng được phép quản lý. Không chạy malware thật trên Kubernetes node.

## 1. Kiến trúc và trạng thái hiện tại

```text
Internet / Router 192.168.2.1
          |
 eth0 192.168.2.98 (DHCP)
 Raspberry Pi Ubuntu
   |-- K3s / Flannel: cni0, flannel.1
   |-- nftables: table inet cyberlab
   |-- Rust IDS: AF_PACKET, flow tracker
 wlan0 192.168.50.1/24
          |
 CyberLab (WPA2) -> Laptop / Smartphone
```

| Thành phần | Giá trị / trạng thái |
|---|---|
| Uplink | eth0, 192.168.2.98/24 |
| Default gateway | 192.168.2.1 |
| Lab | wlan0, 192.168.50.1/24 |
| Pod routes | 10.42.0.0/24, 10.42.1.0/24, 10.42.2.0/24 |
| Service CIDR | 10.43.0.0/16 là giả định mặc định K3s, cần xác nhận |
| IPv4 forwarding | 1, đã bật |
| iptables | v1.8.11 (nf_tables), FORWARD ACCEPT |
| CyberLab table | Đã tồn tại; nội dung và hiệu quả chưa xác nhận |
| hostapd | Lỗi unit is masked đã được báo cáo; chưa xác nhận sửa xong |
| DHCP, IDS, cách ly | Chưa xác nhận |

Không cần cài lại Ubuntu hoặc restart K3s. Dùng console hoặc SSH qua Ethernet. Không thực hiện thay đổi wlan0 qua SSH Wi-Fi. Giữ AP tắt/ngắt client khi thay đổi firewall. Không dùng `nft flush ruleset`, `iptables -F` hoặc restart nftables toàn hệ thống.

## 2. Kiểm tra và sao lưu

```bash
cat /proc/device-tree/model
cat /etc/os-release
ip -br addr
ip route
systemctl is-active NetworkManager systemd-networkd
sudo netplan get
sudo iptables --version
sudo iptables -S FORWARD
sudo nft list tables
sudo nft list table inet cyberlab
sysctl net.ipv4.ip_forward
sudo k3s kubectl get nodes -o wide
sudo k3s kubectl get pods -A -o wide
sudo k3s kubectl get svc -A
```

Nếu dùng K3s agent không có kubeconfig quản trị, chạy kubectl từ máy quản trị cluster. Xác nhận Pod/Service CIDR và các địa chỉ public/external của cluster từ cấu hình quản trị; không giả định chỉ có địa chỉ RFC1918.

```bash
umask 077
mkdir -p ~/cyberlab-backup
sudo nft list ruleset > ~/cyberlab-backup/nftables.txt
sudo iptables-save > ~/cyberlab-backup/iptables.txt
sudo ip6tables-save > ~/cyberlab-backup/ip6tables.txt
sudo cp -a /etc/netplan ~/cyberlab-backup/
sudo nft list table inet cyberlab > ~/cyberlab-backup/cyberlab.nft
```

Sao lưu thêm cấu hình hostapd, dnsmasq và các unit/drop-in hiện có nếu đã chỉnh sửa. Không restore toàn bộ ruleset khi K3s đang hoạt động. Ghi lại trạng thái service ban đầu.

## 3. Cài gói và xác nhận AP Mode

```bash
sudo apt update
sudo apt install -y iw ethtool hostapd dnsmasq nftables rustc cargo build-essential unzip
sudo ethtool -i wlan0
iw dev
iw list | grep -A 15 'Supported interface modes'
```

Cần có dòng `* AP`. Đây chỉ là khả năng driver báo cáo, phải thử thực tế. Kiểm tra `rfkill list` nếu radio bị khóa. Nếu hostapd/dnsmasq đang phục vụ hệ thống khác, không dừng hoặc ghi đè trước khi đánh giá tác động. Với AP CyberLab chuyên dụng, dừng AP trước khi cấu hình.

## 4. Địa chỉ wlan0

Nếu NetworkManager đang quản lý wlan0:

```bash
sudo nmcli device set wlan0 managed no
```

Nếu dùng Netplan/networkd, kiểm tra và vô hiệu hóa cấu hình Wi-Fi client riêng của wlan0; không thay đổi eth0, cni0 hoặc flannel.1. Không chạy hai trình quản lý trên cùng interface.

```bash
sudo ip link set wlan0 down
sudo ip addr flush dev wlan0
sudo ip addr add 192.168.50.1/24 dev wlan0
sudo ip link set wlan0 up
ip -br addr show wlan0
```

Đây là cấu hình tạm thời. Xác nhận subnet không trùng các route hiện có. Phần 9 trình bày cách duy trì sau reboot.

## 5. Firewall riêng tương thích K3s

Tạo `/etc/cyberlab/gateway.nft` bằng `sudo mkdir -p /etc/cyberlab` và `sudoedit /etc/cyberlab/gateway.nft`. Không dùng file lab.nft cũ thay thế bản này nếu cần bảo vệ Kubernetes trước DNAT.

```nftables
table inet cyberlab {
    set protected_networks {
        type ipv4_addr
        flags interval
        elements = { 0.0.0.0/8, 10.0.0.0/8,
            100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16,
            172.16.0.0/12, 192.168.0.0/16,
            224.0.0.0/4, 240.0.0.0/4 }
    }
    chain prerouting_guard {
        type filter hook prerouting priority -150; policy accept;
        iifname "wlan0" meta nfproto ipv6 counter drop
        iifname "wlan0" udp sport 68 udp dport 67 ip daddr { 255.255.255.255, 192.168.50.1 } accept
        iifname "wlan0" ip saddr != 192.168.50.0/24 counter drop
        iifname "wlan0" ip daddr 192.168.50.1 udp dport 53 accept
        iifname "wlan0" ip daddr 192.168.50.1 tcp dport 53 accept
        iifname "wlan0" ip daddr @protected_networks counter drop
    }
    chain input_guard {
        type filter hook input priority -10; policy accept;
        iifname "wlan0" meta nfproto ipv4 udp sport 68 udp dport 67 ip daddr { 255.255.255.255, 192.168.50.1 } accept
        iifname "wlan0" ip daddr 192.168.50.1 udp dport 53 accept
        iifname "wlan0" ip daddr 192.168.50.1 tcp dport 53 accept
        iifname "wlan0" counter drop
    }
    chain forward_guard {
        type filter hook forward priority -10; policy accept;
        iifname "wlan0" ct state invalid counter drop
        iifname "wlan0" ip saddr != 192.168.50.0/24 counter drop
        iifname "wlan0" ip daddr @protected_networks counter drop
        iifname "wlan0" oifname "eth0" meta nfproto ipv4 counter accept
        iifname "eth0" oifname "wlan0" ip daddr 192.168.50.0/24 ct state established,related counter accept
        iifname "wlan0" counter drop
        oifname "wlan0" counter drop
    }
    chain postrouting_nat {
        type nat hook postrouting priority 99; policy accept;
        iifname "wlan0" oifname "eth0" ip saddr 192.168.50.0/24 counter masquerade
    }
}
```

Bổ sung public IP, external service IP và các mạng bảo vệ thực tế vào set trước khi sử dụng. DNS proxy là ngoại lệ có chủ đích. Firewall không phải sandbox malware; DNS, Internet và dịch vụ công khai vẫn có rủi ro. AP isolation phụ thuộc driver. ACCEPT tại một base chain không vượt qua DROP ở chain khác.

Tạo `/usr/local/sbin/cyberlab-firewall` (sudoedit) để nạp riêng bảng CyberLab bằng transaction:

```bash
#!/bin/bash
set -euo pipefail
TMP=$(mktemp)
trap 'rm -f "$TMP"' EXIT
if nft list table inet cyberlab >/dev/null 2>&1; then
    echo 'delete table inet cyberlab' > "$TMP"
fi
cat /etc/cyberlab/gateway.nft >> "$TMP"
nft -c -f "$TMP"
nft -f "$TMP"
```

```bash
sudo chown root:root /usr/local/sbin/cyberlab-firewall
sudo chmod 750 /usr/local/sbin/cyberlab-firewall
sudo /usr/local/sbin/cyberlab-firewall
sudo nft list table inet cyberlab
```

Nếu lỗi cú pháp, dừng lại; không tiếp tục bật AP. Không thay đổi ip_forward (K3s đang cần giá trị 1). Không chỉnh các chain KUBE/FLANNEL/CNI.

## 6. hostapd: cấu hình và xử lý unit masked

Tạo `/etc/hostapd/cyberlab.conf`:

```ini
interface=wlan0
driver=nl80211
ssid=CyberLab
country_code=DE
hw_mode=g
channel=6
wmm_enabled=1
wpa=2
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
wpa_passphrase=REPLACE_WITH_UNIQUE_PASSWORD
ap_isolate=1
```

Đổi country_code theo quốc gia thực tế; thay mật khẩu bằng chuỗi riêng 8–63 ký tự. Không chia sẻ file chứa mật khẩu.

```bash
sudo chmod 600 /etc/hostapd/cyberlab.conf
systemctl is-enabled hostapd
sudo systemctl unmask hostapd
sudo systemctl daemon-reload
systemctl cat hostapd
```

Nếu unit dùng DAEMON_CONF, đặt trong `/etc/default/hostapd`:

```ini
DAEMON_CONF="/etc/hostapd/cyberlab.conf"
```

Nếu unit dùng đường dẫn cố định, cấu hình đúng đường dẫn mà `systemctl cat hostapd` chỉ ra; không giả định mọi Ubuntu giống nhau. Không chạy hostapd thủ công đồng thời với service. Thiết lập dependency ở phần 9 trước khi start service.

## 7. DHCP/DNS

Tạo `/etc/dnsmasq.d/cyberlab.conf` (kiểm tra cấu hình hiện có không xung đột):

```ini
interface=wlan0
bind-interfaces
listen-address=192.168.50.1
dhcp-range=192.168.50.10,192.168.50.200,255.255.255.0,12h
dhcp-option=3,192.168.50.1
dhcp-option=6,192.168.50.1
domain-needed
bogus-priv
```

```bash
sudo dnsmasq --test
sudo ss -luntp
```

Kiểm tra DNS upstream hoạt động và không tạo vòng lặp. Nếu dnsmasq đang phục vụ mạng khác, dùng instance riêng thay vì ghi đè cấu hình. Không tắt systemd-resolved hoặc DNS Kubernetes tùy tiện.

## 8. Rust IDS v0.2.1

Dùng archive `rust-ids-v021.zip` đã tạo trước đó. Chép vào Pi qua Ethernet, ví dụ từ máy quản trị:

```bash
scp rust-ids-v021.zip ubuntu@192.168.2.98:~/
```

Đổi username theo tài khoản thực tế. Trên Pi:

```bash
cd ~
unzip rust-ids-v021.zip
cd rust-ids-v021
cargo check
cargo test
cargo build --release
sudo ./target/release/rust-ids wlan0 192.168.50.0/24
```

Nếu thư mục đã tồn tại, không ghi đè các chỉnh sửa của bạn. Mở terminal khác trong cùng thư mục:

```bash
tail -F flows.jsonl alerts.jsonl
```

IDS chỉ capture wlan0; ghi IPv4 TCP/UDP có ít nhất một endpoint thuộc Lab. Scan detector chỉ xử lý nguồn local. Flow hai chiều, hướng packet đầu tiên quan sát được không nhất thiết là initiator. UDP idle 30 giây, TCP thông thường 120 giây, active timeout 300 giây. Không lưu payload; chưa hỗ trợ IPv6, raw 802.11, full TCP reassembly, malware classification hoặc log rotation. Chưa biên dịch/kiểm thử trên Pi của bạn.

## 9. systemd và khởi động lại

### 9.1 Firewall service

Tạo `/etc/systemd/system/cyberlab-firewall.service`:

```ini
[Unit]
Description=CyberLab isolated firewall
Before=hostapd.service dnsmasq.service rust-ids.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/cyberlab-firewall
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
```

### 9.2 IP wlan0 cố định

Chỉ chọn một phương thức. Nếu networkd/Netplan đang quản lý wlan0, chỉnh cấu hình phù hợp với renderer hiện tại và thử bằng console. Nếu dành riêng wlan0 cho hostapd và đã cấu hình trình quản lý mạng bỏ qua wlan0 vĩnh viễn, có thể dùng unit `/etc/systemd/system/cyberlab-address.service`:

```ini
[Unit]
Description=CyberLab AP address
BindsTo=sys-subsystem-net-devices-wlan0.device
After=sys-subsystem-net-devices-wlan0.device cyberlab-firewall.service
Requires=cyberlab-firewall.service
Before=hostapd.service dnsmasq.service

[Service]
Type=oneshot
ExecStart=/usr/sbin/ip link set wlan0 up
ExecStart=/usr/sbin/ip addr replace 192.168.50.1/24 dev wlan0
RemainAfterExit=yes
```

Kiểm tra `command -v ip` và chỉnh đường dẫn nếu cần. Với NetworkManager, có thể cấu hình unmanaged vĩnh viễn bằng file `/etc/NetworkManager/conf.d/90-cyberlab.conf`:

```ini
[keyfile]
unmanaged-devices=interface-name:wlan0
```

Kiểm tra các unmanaged-devices hiện có trước khi thêm; tránh ghi đè cấu hình khác. Không restart NetworkManager từ xa. Nếu chưa xác nhận renderer, chỉ chạy cấu hình tạm thời, chưa enable AP sau reboot.

### 9.3 Dependency hostapd

```bash
sudo systemctl unmask hostapd
sudo systemctl edit hostapd.service
```

Nếu dùng unit địa chỉ ở trên, thêm:

```ini
[Unit]
Requires=cyberlab-firewall.service cyberlab-address.service
After=cyberlab-firewall.service cyberlab-address.service
```

Nếu dùng phương thức địa chỉ khác, bỏ dependency cyberlab-address và đảm bảo địa chỉ sẵn sàng trước DHCP. Với dnsmasq chuyên dụng, `sudo systemctl edit dnsmasq.service` và thêm dependency tương tự. Không áp dụng cho dnsmasq dùng chung mà chưa đánh giá tác động.

### 9.4 IDS service

```bash
cd ~/rust-ids-v021
sudo install -m 755 target/release/rust-ids /usr/local/bin/rust-ids
id rustids || sudo useradd --system --no-create-home --shell /usr/sbin/nologin rustids
```

Tạo `/etc/systemd/system/rust-ids.service`:

```ini
[Unit]
Description=Rust CyberLab IDS
Requires=hostapd.service cyberlab-firewall.service
After=hostapd.service cyberlab-firewall.service

[Service]
User=rustids
Group=rustids
ExecStart=/usr/local/bin/rust-ids wlan0 192.168.50.0/24
LogsDirectory=rust-ids
WorkingDirectory=/var/log/rust-ids
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
UMask=0077
Restart=on-failure
RestartSec=5
CPUWeight=50
MemoryHigh=128M
MemoryMax=256M

[Install]
WantedBy=multi-user.target
```

Giới hạn RAM chỉ là đề xuất, cần benchmark. Dừng IDS thủ công trước khi start service. Kiểm tra các unit trước khi chạy:

```bash
sudo systemctl daemon-reload
sudo systemctl start cyberlab-firewall
sudo nft list table inet cyberlab
sudo systemctl start hostapd
sudo systemctl restart dnsmasq
sudo systemctl start rust-ids
```

Chỉ sau khi nghiệm thu phần 10 và xác nhận IP persistent mới enable:

```bash
sudo systemctl enable cyberlab-firewall hostapd dnsmasq rust-ids
```

Không cần enable cyberlab-address vì dependency sẽ kéo unit lên. Không reboot để thử nếu chưa có console dự phòng. Dependency chỉ bảo đảm thứ tự khởi động, không giám sát firewall bị xóa trong runtime.

## 10. Nghiệm thu và vận hành

Trên Pi:

```bash
systemctl is-active cyberlab-firewall hostapd dnsmasq rust-ids
iw dev wlan0 info
ip -br addr show wlan0
sudo iw dev wlan0 station dump
sudo cat /var/lib/misc/dnsmasq.leases
sudo nft list table inet cyberlab
sudo tail -F /var/log/rust-ids/flows.jsonl /var/log/rust-ids/alerts.jsonl
```

Trên laptop đáng tin cậy kết nối CyberLab, tắt các uplink khác trong lúc thử để tránh nhầm đường đi:

```bash
ip -br addr
ip route
curl -4 -I --connect-timeout 5 https://example.com
ping -c 3 192.168.2.1
curl -k --connect-timeout 3 https://192.168.2.98:6443
ssh -o ConnectTimeout=3 ubuntu@192.168.50.1
```

Internet phải hoạt động; các truy cập nội bộ/SSH/API phải bị chặn. Kiểm tra thêm một Pod IP và Service IP thuộc cluster của bạn, và client-to-client isolation. Xác nhận counter DROP tăng; timeout riêng lẻ không chứng minh cách ly. Kiểm tra cả IPv6 và các public endpoint cluster nếu có.

```bash
sudo watch -n 2 nft list table inet cyberlab
sudo k3s kubectl get nodes
sudo k3s kubectl get pods -A
ps -C rust-ids -o pid,%cpu,%mem,rss,etime
df -h /var/log
```

NAT counter chỉ đếm packet thiết lập NAT, không phải toàn bộ flow. IDS có thể thấy cả packet bị firewall chặn. So sánh workload và kết nối giữa node trước/sau, không chỉ trạng thái Ready.

- [ ] AP Mode và DHCP hoạt động.
- [ ] Internet IPv4 hoạt động trên client.
- [ ] Home LAN, Pod, Service, API và SSH bị chặn, counter xác nhận.
- [ ] IPv6 và client-to-client isolation được kiểm tra.
- [ ] K3s nodes, pods và workload hoạt động bình thường.
- [ ] Flow log chứa IP của từng client.
- [ ] CPU/RAM/disk phù hợp; có kế hoạch quản lý log.
- [ ] Firewall và IP persistent, kiểm thử lại sau reboot có kiểm soát.

## 11. Xử lý lỗi

| Lỗi | Kiểm tra / hướng xử lý |
|---|---|
| Cannot edit hostapd.service: unit is masked | `sudo systemctl unmask hostapd`, daemon-reload, kiểm tra is-enabled, rồi edit lại |
| No such file or directory: table inet cyberlab | `sudo nft list tables`; kiểm tra file và nạp bằng script riêng; `nft -c` chỉ kiểm tra, không nạp |
| hostapd device busy | `iw dev`, `pgrep -a hostapd`, kiểm tra network manager; không chạy hai instance |
| AP không xuất hiện | `journalctl -u hostapd -n 50`, kiểm tra rfkill, AP mode, country/channel |
| Client không nhận IP | Kiểm tra wlan0 IP, dnsmasq log, DHCP port và firewall counters |
| Có IP nhưng không Internet | Kiểm tra default route, DNS, NAT, FORWARD chain K3s; không đổi policy toàn cục |
| IDS không có flow | Kiểm tra interface, quyền CAP_NET_RAW, subnet, tạo TCP/UDP traffic và chờ timeout |
| nftables.service inactive | Không đồng nghĩa kernel không có rule; dùng nft list tables, không restart toàn hệ thống |

```bash
sudo journalctl -u hostapd -u dnsmasq -u cyberlab-firewall -u rust-ids -n 80 --no-pager
sudo iptables -S FORWARD
sudo nft list table inet cyberlab
ip route
```

## 12. Rollback an toàn

Ngắt client và dừng AP trước. Chỉ dừng dnsmasq nếu dành riêng CyberLab. Dừng cả hostapd thủ công nếu có.

```bash
sudo systemctl disable --now rust-ids hostapd
sudo systemctl disable --now dnsmasq # chỉ nếu chuyên dụng
sudo systemctl disable --now cyberlab-firewall
sudo systemctl stop cyberlab-address # nếu đã tạo
sudo nft delete table inet cyberlab # chỉ nếu muốn gỡ riêng bảng Lab
sudo ip addr del 192.168.50.1/24 dev wlan0
```

Khôi phục các file cấu hình và drop-in đã thay đổi từ bản sao lưu; nếu tạo unmanaged file riêng, gỡ file đó rồi khôi phục quản lý wlan0 theo renderer ban đầu. Chỉ khôi phục bảng CyberLab cũ nếu cần, không restore toàn bộ ruleset. Giữ IPv4 forwarding = 1 cho K3s. Kiểm tra lại SSH Ethernet, nodes, pods và workload. Không bật AP trở lại khi firewall chưa được xác nhận.

## 13. Giới hạn và bước tiếp theo

Cấu hình được tổng hợp từ routing table và kết quả iptables/nftables người dùng cung cấp; chưa chạy trên Raspberry Pi, chưa xác nhận chipset, Ubuntu renderer, Service CIDR hay nội dung bảng hiện tại. Các lệnh và unit cần kiểm thử tại chỗ. File này là hướng dẫn, không phải installer tự động. Bản source Rust giữ nguyên v0.2.1; các thay đổi K8s nằm ở cấu hình Gateway. Tiếp theo: v0.2.2 Device Inventory (ARP/DHCP, MAC/IP mapping, thống kê per-device), sau đó v0.3 PACKET_MMAP và đo packet drop.
