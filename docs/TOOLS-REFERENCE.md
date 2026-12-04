# CVE Lab toolkit — phân vai các file trong project

Bảng này giải thích mỗi file làm việc gì, dùng ở đâu, và cách kết hợp 3 nhóm
**SSH / HTTP exploit / Elastic API** để làm một full-cycle Incident Response.

---

## 1. Nhóm A — SSH layer (quản lý server từ xa)

| File | Chức năng |
|---|---|
| **remote.py** | SSH helper qua paramiko, đọc `.env`. TARGET=webserver/elastic. Dùng để cài Docker, build PHP, systemd, auditd, sync clock... từ Windows lên Linux server |
| `deploy/host/*.sh` | Bash script chạy trên server qua `remote.py exec` (setup-host-lab.sh, build-php84.sh, fixfpm.sh...) |

**Usage:**
```bash
# Check server
TARGET=webserver python remote.py check     # hostname / date / whoami

# Upload file từ máy Windows lên server
TARGET=webserver python remote.py upload ./poc.js /tmp/poc.js

# Chạy lệnh SSH từ xa
TARGET=webserver python remote.py exec "systemctl status cve-rsc"
TARGET=elastic python remote.py exec "cat /etc/os-release | head -3"
```

---

## 2. Nhóm B — HTTP exploit layer (kịch bản attacker)

| File | Chức năng |
|---|---|
| **attack.py** | Bản **đơn giản**: tạo payload Flight 5-field, POST trực tiếp tới target hard-code `10.1.50.20:4001/action`. Dùng cho demo nhanh |
| **exploit-remote.py** | Bản **advanced CLI**: `--target` (URL bất kỳ), `--check` (recon GET / tìm Next.js hint), `--cmd` (lệnh shell tự chọn), `--no-execute` (in body để test qua curl) — để tấn công từ bất kỳ máy nào |

**Usage:**
```bash
# Recon trước (không payload) — tìm Next.js / RSC hints
python exploit-remote.py --target http://10.1.50.20:4001/action --check

# Gửi lệnh thật
python exploit-remote.py --target http://10.1.50.20:4001/action \
    --cmd "id; cat /etc/passwd"

# In payload (để dùng qua curl / postman)
python exploit-remote.py --target ... --no-execute

# Bản đơn giản (hard-code)
python attack.py "cat /etc/passwd"
```

**Kết quả:** request treo vì gadget chiếm thenable → output lệnh chỉ nằm server-side
(journald `cve-rsc`), không trả về client.

---

## 3. Nhóm C — Elastic API layer (verify log đã về / query KQL)

| File | Chức năng |
|---|---|
| **es-query.py** | Query kit chuẩn: `--kw` (keyword), `--index` (data stream), `--field`, `--since` (minutes lookback), `--size`, `--list` (list data streams) |
| `_es*.py` (tạm, có thể xoá) | các script debug cụ thể |

**Usage:**
```bash
# Tìm RCE marker trong 30 phút
python es-query.py --kw "__PWN_BEGIN__" --since 30

# Tìm lệnh attacker đã gõ
python es-query.py --kw "cat secret.txt" --since 60

# Tìm HTTP 503 (PHP2Shell pre-condition)
python es-query.py --kw "503" --index logs-apache.access-default

# Tìm auditd execve của www-data (RCE syscall)
python es-query.py --kw "type=EXECVE" --index logs-system.syslog-default

# Search theo field cụ thể (nếu muốn)
python es-query.py --kw "cve-multi-lab-portal" --field user_agent.original

# List toàn bộ data streams
python es-query.py --list
```

---

## 4. Sử dụng kết hợp 3 lớp — full Incident Response workflow

```text
Bước 1 — exploit-remote.py (attack, tạo dữ liệu)
    python exploit-remote.py --target http://10.1.50.20:4001/action \
        --cmd "cat /etc/passwd"
    → output treo (expected) — payload đã thực thi

Bước 2 — remote.py (ssh tới server, xem log tại host)
    TARGET=webserver python remote.py exec \
        "journalctl -u cve-rsc --since '5 min ago' | grep -A3 PWN"
    → thấy __PWN_BEGIN__, __EXEC_CMD__, uid=33(www-data), output thật

Bước 3 — es-query.py (verify log về ES chưa)
    python es-query.py --kw "__PWN_BEGIN__" --since 15
    python es-query.py --kw "cat /etc/passwd" --since 15
    python es-query.py --kw "503" --index logs-apache.access-default
    python es-query.py --kw "type=EXECVE" --index logs-system.syslog-default

Bước 4 — Kibana KQL (dùng GUI)
    message: "__PWN_BEGIN__" or message: "__EXEC_CMD__"
    → Timeline Discovery + Alert rule
```

---

## 5. Danh sách file hiện có — full tree

```text
cve-multi-lab/
├── .env                                # SSH credentials (KHÔNG commit)
├── .env.example                        # cấu hình mẫu
├── .gitignore
├── docker-compose.yml                  # Docker mode
├── run.ps1 / run.cmd                   # Windows launcher
├── README.md
├── HƯỚNG-DẪN-SỬ-DỤNG.md
│
├── docs/
│   ├── CLOCK-SKEW-ELASTIC-FORENSICS.md   # Case study clock skew
│   ├── DETECTION-RULES.md                # Document 9 detection rules
│   ├── detection-rules.ndjson            # NDJSON import file
│   └── TOOLS-REFERENCE.md                # file này
│
├── deploy/host/                        # Bare-metal scripts
│   ├── setup-host-lab.sh
│   ├── build-php84.sh
│   ├── fixfpm.sh, fixproxy2.sh, smoke.sh
│   └── README.md
│
├── remote.py                           # SSH helper (Nhóm A)
├── attack.py                           # exploit đơn giản (Nhóm B)
├── exploit-remote.py                   # exploit advanced (Nhóm B)
├── es-query.py                         # Elastic query kit (Nhóm C)
│
├── portal/                             # UI + API điều phối
│   ├── server.js
│   └── public/index.html
│
├── labs/
│   ├── react2shell/                    # CVE-2025-55182 lab
│   │   ├── server.js                   #   Flight endpoint + CLF access log
│   │   ├── Dockerfile / Dockerfile.prebuilt
│   │   └── package.json / public
│   └── php2shell/                      # CVE-2026-109618 lab
│       ├── Dockerfile, start.sh
│       ├── lab.ini, apache-lab.conf
│       └── app/index.php
│
└── _*.py                               # debug tạm (nên xóa sau khi xong)
```

---

## 6. Khuyến nghị cải tiến

Nếu muốn chuẩn hoá toolkit (share với người khác, dùng cho lab mới):

1. **`exploit-remote.py`** — thêm `--output-method` (http-callback / dns-exfil / file-write)
   để minh hoạ cách lấy output về máy attacker với C2 đơn giản.
2. **`es-query.py`** — thêm `--output json|table|grep`, `--export csv` cho report.
3. **`remote.py`** — thêm `--host-override` và `--no-interactive`.
4. Tạo **Makefile** với target `make deploy`, `make attack`, `make verify`, `make audit`.
