# Bare-metal host deployment (Ubuntu 24.04 + Apache) — KHÔNG Docker

Các script để chạy lab **ngay trên host** thay vì trong container, để RCE
thực thi bằng user thật (`www-data`) trên filesystem thật của host.

> ⚠️ Bare-metal = RCE chạm filesystem thật. Chỉ làm trên lab/staging host
> bạn sở hữu. Scripts đã được test trên Ubuntu 24.04 + Apache 2.4.58.

## Trình tự

```bash
# 0) Docker cũ (nếu có) tắt để giải phóng 8080
cd /opt/cve-multi-lab && docker compose down || true

# 1) systemd unit cho portal + RSC node app
bash deploy/host/setup-host-lab.sh
#   - cve-rsc.service    : node --conditions=react-server server.js  :4001 (www-data)
#   - cve-portal.service : node server.js :8080
#   - docroot PHP /var/www/cvelab (+ secret.txt demo)

# 2) build PHP 8.4.26 upstream (VULNERABLE cho CVE-2026-109618)
#    Lý do: Ubuntu backport patch vào gói php8.3 mà KHÔNG đổi version string
#    (php -v vẫn 8.3.6 nhưng đã vá) → phải build upstream để vulnerable
bash deploy/host/build-php84.sh        # ~10-15 phút trên 2 vCPU, tạo /opt/php84

# 3) sửa FPM pool: listen.owner=www-data, pm.max_children=20
bash deploy/host/fixfpm.sh

# 4) Apache vhost :8082 → ProxyPassMatch fcgi (KHÔNG dùng SetHandler — nuốt body)
bash deploy/host/fixproxy2.sh

# 5) smoke test
bash deploy/host/smoke.sh
```

## Những cột mốc hay vấp (đã xử lý trong scripts)

| Hiện tượng | Nguyên nhân | Fix |
|---|---|---|
| `raw_len=0`, `nPOST=0` dù POST multipart có CL | Apache `SetHandler proxy:fcgi` nuốt body | `ProxyPassMatch ^/(.*\.php)$ fcgi://… disablereuse=on` |
| 503 ngay cả GET nhỏ | FPM unix socket `root:root` — Apache không kết nối được | `listen.owner = www-data` trong pool conf |
| OOM có trong log nhưng client nhận 503 | PHP-FPM OOM-abort giữa stream → Apache `Broken pipe sending stdin` | **Đây chính là trigger** — verdict logic coi 503 + "Service Unavailable" = vulnerable |
| Portal 19MB nhưng server nhận lệch | `http.request` với body string → chunked | Gửi `Buffer.from(body)` + header `content-length` |
| `apt-get changelog` vẫn thấy bản cũ đã vá | Ubuntu backport patch không đổi version string | Build upstream từ source (`build-php84.sh`) |

## Lý do bare-metal: RCE chạm filesystem thật

| Docker | Bare-metal |
|---|---|
| RCE ở trong container (`hostname` = container id), **không** thấy FS host | RCE chạy bằng `www-data` trên host, **đọc được file trên host** (nếu quyền cho phép) |
| "container escape" cần thêm vuln | truy cập file = truy cập như một web worker thật |

Kiểm chứng sau deploy:

```bash
curl http://127.0.0.1:8080/api/labs/react2shell/fire \
  -X POST -H 'content-type: application/json' \
  -d '{"mode":"exec","cmd":"hostname; whoami; cat /var/www/cvelab/secret.txt"}'
```

## Quyền

`cve-rsc` chạy user `www-data` — **cùng user với website thật**. Muốn giới hạn
phạm vi RCE, tạo user riêng:

```bash
useradd -r -s /usr/sbin/nologin labrsc
chown -R labrsc /opt/cve-multi-lab/labs/react2shell
sed -i 's/^User=www-data/User=labrsc/' /etc/systemd/system/cve-rsc.service
systemctl daemon-reload && systemctl restart cve-rsc
```

## Scripts

| File | Mục đích |
|---|---|
| `setup-host-lab.sh` | systemd units (portal + RSC), docroot PHP, vhost :8081 (mod_php cũ) |
| `build-php84.sh` | build PHP 8.4.26 upstream → `/opt/php84`, FPM :9001, systemd `php84-fpm` |
| `fixdeps.sh` | cài build deps / fix apt broken |
| `fixfpm.sh` | pool conf chuẩn (socket ACL, pm workers, ini limits) |
| `fixproxy2.sh` | vhost :8082 dùng ProxyPassMatch (body forwarding đúng) |
| `smoke.sh` | curl checks 4001 / 8082 / 8080 |
