# Case Study: Mất Log Forensics do Clock Skew — Elastic Agent Drop Toàn Bộ Event

> **Bối cảnh:** Lab CVE (React2Shell + PHP2Shell) chạy bare-metal trên `G1-WebServer-01`,
> được giám sát bằng Elastic Agent 8.19.19 (Fleet-managed) về cluster ELK tại `10.1.10.10`.
> Sau khi khai thác tấn công thành công nhiều lần, Kibana **không có log nào** về cuộc tấn công.
> Đây là phân tích đầy đủ quá trình điều tra root cause, cách khắc phục và bài học rút ra.

---

## 1. Biểu hiện ban đầu

| Triệu chứng | Chi tiết |
|---|---|
| ✅ Tấn công thành công trên host | HTTP 503 sau POST 19MB; RCE đọc `secret.txt`, marker `__PWN_BEGIN__` trong journald |
| ❌ Kibana không thấy gì | KQL `message: "__PWN_BEGIN__"` và `http.response.status_code: 503` đều không có hit |
| ✅ Agent "healthy" | `elastic-agent status` → HEALTHY, Fleet Connected |
| ✅ Metricbeat vẫn có metrics | apache `server-status`, system CPU/RAM vẫn về bình thường |

**Điều kiện mâu thuẫn:** Agent reported healthy + metrics vẫn về + log tấn công không về.
Điều này thường gây nhầm tưởng rằng "chưa có gì xảy ra". Trên thực tế, pipeline đã hỏng từ lâu.

---

## 2. Quá trình điều tra (bước từng bước)

### Bước 1 — Xác nhận log tồn tại trên host (bằng chứng vật lý)

grep trực tiếp các file trên host, độc lập pipeline Elastic:

```bash
# Apache access log — 2 request POST 503 từ portal:
grep '"POST' /var/log/apache2/other_vhosts_access.log | grep 503
# php2shell.lab:80 127.0.0.1 - - [01/Dec/2026:17:56:26 +0700] "POST / HTTP/1.1" 503 566 "-" "cve-multi-lab-portal/1.0"

# PHP FPM error — chữ ký CVE-2026-109618:
grep 'Fatal' /var/log/php84-cvelab-error.log
# PHP Fatal error: Allowed memory size of 16777216 bytes exhausted ... in Unknown on line 0

# journald — RCE React2Shell 10 lần:
journalctl -u cve-rsc | grep -c '__PWN_END__'    # = 10
```

→ Log vẫn là **tài nguyên forensics tồn tại độc lập** với pipeline.

### Bước 2 — Đọc cấu hình input thực tế của Elastic Agent

```bash
/opt/Elastic/Agent/elastic-agent diagnostics -f /tmp/agentdiag.zip
unzip /tmp/agentdiag.zip -d /tmp/agentdiag
grep -A3 'paths:' /tmp/agentdiag/components/log-default/beat-rendered-config.yml
```

Kết quả: Agent **đang track đúng các file cần**:

```text
- /var/log/apache2/access.log*
- /var/log/apache2/other_vhosts_access.log*
- /var/log/apache2/error.log*
- /var/log/auth.log*
- /var/log/syslog*
```

→ Config input không phải nguyên nhân.

### Bước 3 — Đọc beats registry: agent TAIL tới đâu rồi?

```bash
tar -xzf /tmp/agentdiag/components/log-default/registry.tar.gz -C /tmp/ldreg
python3 -c "import json; d=json.load(open('/tmp/ldreg/registry/filebeat/2396145.json')); [print(e['source'], e['offset']) for e in d]"
```

```text
/var/log/apache2/error.log                offset =   245    (size 20754)
/var/log/apache2/other_vhosts_access.log  offset =     0    (size 39939) ← chứa tấn công!
/var/log/apache2/access.log               offset = 46592    (size 323743) ← chứa tấn công!
```

→ **Harvester track file rồi nhưng offset không tăng** — beats đang bị block ở output.

### Bước 4 — Đọc `beat_metrics.json` để tìm lỗi output

```bash
python3 -c "
import json, glob
for f in glob.glob('/tmp/agentdiag/components/*/beat_metrics.json'):
    d = json.load(open(f)); lb = d.get('libbeat', {})
    o = lb.get('output', {})
    print(f.split('/')[3], '| total:', o.get('events', {}).get('total'),
          '| acked:', o.get('events', {}).get('acked'),
          '| dropped:', o.get('events', {}).get('dropped'),
          '| read.errors:', (o.get('read') or {}).get('errors'))
"
```

```text
component X: events.total = 1570, acked = 0, dropped = 1570, read.errors = 1569
component Y: events.total = 5480, acked = 0, dropped = 5480, read.errors = 783
```

→ **Elasticsearch từ chối index toàn bộ**: `write` thành công (bytes tăng, `errors=0`),
nhưng ES response không được ack → events bị classify là `dropped`.

### Bước 5 — Tìm **lý do cụ thể** trong agent event log

```bash
grep -h 'dropped' /opt/Elastic/Agent/data/elastic-agent-*/logs/events/*.ndjson | tail -1
```

Bằng chứng quyết định (JSON trong log):

```json
{
  "type": "timestamp_error",
  "reason": "the document timestamp [2026-12-01T12:41:41.000Z] is outside of
             ranges of currently writable indices
             [...][2026-11-08T21:29:56Z, 2026-12-01T06:14:50Z]"
}
```

**Root cause xác định: clock skew giữa host sinh log và cluster ILM.**

---

## 3. Root cause: Clock skew 7 giờ trên host sinh log

Đo đồng hồ cả 2 máy:

| Máy | Clock UTC | So với giờ thật |
|---|---|---|
| `G1-ELASTIC-01` (10.1.10.10) — nơi chạy ES | `05:47 UTC` | ✅ đúng |
| `G1-WebServer-01` (10.1.50.20) — nơi sinh log | `12:41 "UTC"` | ❌ **nhanh 7 giờ** |

**Nguyên nhân gốc:** WebServer cấu hình `Time zone: Asia/Ho_Chi_Minh` nhưng đồng hồ
**đang chạy giờ địa phương (19:47 = 12:47 UTC trên đồng hồ vật lý) và gắn nhãn UTC**.
Hệ quả: mọi event phát ra từ host có `@timestamp = 12:47 UTC` — tức "trong tương lai"
so với ES cluster (thực tế đúng lúc đó là `05:47 UTC`).

**Cơ chế fail:** Data stream index có "writable window" — khi event có timestamp
vượt quá window (in the future so với đồng hồ ES), Elasticsearch **từ chối**
(`timestamp_error`) thay vì tự roll-over. ILM rollover dựa trên đồng hồ ES, và vì
ES thấy event "tương lai" → `dropped`.

---

## 4. Cách khắc phục

### 4.1 Đồng bộ đồng hồ host sinh log về đúng UTC (bước chính)

Lấy giờ chuẩn từ một máy đã sync (ES server), set trực tiếp:

```python
# fix-clock.py — chạy trên G1-WebServer-01, tham chiếu G1-ELASTIC-01
import paramiko, subprocess
c = paramiko.SSHClient(); c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
c.connect("10.1.10.10", username="socadmin", password="***", timeout=20,
          look_for_keys=False, allow_agent=False)
_, out, _ = c.exec_command("date -u +%Y-%m-%d\\ %H:%M:%S")
real = out.read().decode().strip()
c.close()

subprocess.run("timedatectl set-ntp false", shell=True)          # tạm dừng NTP
subprocess.run(["timedatectl", "set-time", f"{real} UTC"])       # set UTC
subprocess.run("timedatectl set-ntp true",  shell=True)          # bật lại NTP
```

### 4.2 Force rollover toàn bộ data stream (mở writable window mới)

Sau khi clock về đúng, các backing index cũ vẫn khóa window cũ → cần roll-over:

```python
# es-rollover.py — ép tất cả data stream roll-over
import base64, json, ssl, urllib.request
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
HDRS = {"Authorization": "Basic " + base64.b64encode(b"elastic:***").decode(),
        "Content-Type": "application/json"}
def es(m, path, body=None):
    req = urllib.request.Request("https://10.1.10.10:9200" + path, method=m,
                                 headers=HDRS, data=json.dumps(body).encode() if body else None)
    with urllib.request.urlopen(req, timeout=45, context=ctx) as r:
        return json.loads(r.read())

names = [d["name"] for d in es("GET", "/_data_stream?filter_path=data_streams.name")["data_streams"]]
targets = [n for n in names if n.startswith(("logs-", "metrics-"))]

ok, fail = 0, []
for n in targets:
    rc, r = es("POST", f"/{n}/_rollover")
    (ok, fail)[rc not in (200, 409)]  # 409 = đã roll-over rồi, coi như OK
print(f"rollover OK: {ok} / {len(targets)}")
# kết quả thực tế: 50/50 OK
```

### 4.3 Kiểm chứng end-to-end

Bắn lại tấn công OOM, sau ~30 giây truy vấn ES bằng credential (KQL-equivalent):

```POST /logs-apache.access-default/_search
{"query": {"bool": {"must": [
    {"match": {"http.request.method": "POST"}},
    {"match": {"user_agent.original": "cve-multi-lab-portal"}}]}}}
```

```text
total = 332 hits
  2026-12-01T12:54:48Z | method=POST | code=503 | ua=cve-multi-lab-portal/1.0   ← tấn công
  2026-12-01T12:54:48Z | method=POST | code=200 | ua=cve-multi-lab/1.0          ← cross-check
```

✅ Log tấn công đã về đầy đủ trong Kibana.

---

## 5. Bài học rút ra

### 5.1 Giám sát phải giám sát cả chính giám sát

`elastic-agent status` HEALTHY không có nghĩa pipeline hoạt động. Metrics vẫn về
đều (metricbeat) trong khi logs bị drop. **"Healthy agent, empty index"** là trạng thái
phổ biến nhất trong SOC thực tế và bị bỏ sót thường xuyên nhất.

**Bài học:** cần một **cảnh báo tổng hợp (meta-monitoring)** — so sánh event throughput
của từng data stream với baseline. Drop-rate `acked=0, dropped>0` phải触发 alert.

### 5.2 Clock skew là "silent killer" của forensics

Clock lệch không tạo error ồn ào; ES từ chối âm thầm. **Hậu quả kép:**

- Trước sự kiện: mất log real-time, SOC blind
- Sau sự kiện: không thể dùng log để điều tra vì các log gốc vẫn còn trên host
  nhưng không có trong SIEM

**Kiểm tra clock skew chuẩn** — so clock từ 2 máy:
```bash
date -u +%s   # trên cả 2 máy, chênh > 60s là vấn đề
```

Hoặc dùng **chrony tracking** so `stratum` và `last offset`.

### 5.3 Đọc `agent diagnostics` là cách debug nhanh nhất

Không cần credential ES/Kibana để chẩn đoán — chỉ cần SSH vào host:

| File trong diagnostics zip | Cho biết gì |
|---|---|
| `components/*/beat-rendered-config.yml` | Agent đang tail những file nào |
| `components/*/registry.tar.gz` | Harvester đã tail tới offset nào — so với size thật |
| `components/*/beat_metrics.json` | `acked/dropped/read.errors` — pipeline còn sống không |
| `logs/events/*.ndjson` | **Lỗi ES cụ thể** — bao gồm JSON `timestamp_error`, `403 readonly`… |

Làm chủ bộ này rút ngắn thời gian debug từ hàng giờ xuống phút.

### 5.4 Event có `@timestamp` trong tương lai bị drop, không tự roll-over

Đây là hành vi mặc định của **data stream + ILM rollover** với `@timestamp in the future`.
Cách phòng tránh:

- Đồng bộ NTP trên **tất cả** máy sinh log + máy ES
- Trong Fleet: bật cảnh báo "Agent clock skew" (Metrics → `system.clock`)
- Nếu môi trường không có internet: dùng 1 NTP server LAN làm nguồn chuẩn duy nhất

### 5.5 Đọc `php -v` không đủ — version string ≠ patched status

Trường hợp phát hiện khi điều tra (bài học song song):

```text
php -v  →  8.3.6 (< 8.3.36, nghe như vulnerable)
apt-get changelog php8.3  →  debian/patches/CVE-2026-109618_109619.patch   ← ĐÃ VÁ
```

Ubuntu backport bản vá mà **không đổi version string**. Điều ngược lại đúng với
Next.js/React (vendor riêng). Kết luận: **chỉ tin vào `npm audit`/`apt changelog`/security
scanner, không tin version number đơn thuần.**

### 5.6 Pipeline log "sống thật" cần 3 lớp kiểm chứng

Mỗi khi triển khai log mới, chạy đủ:

1. **Source exists** — file log/host log có thật, có nội dung
2. **Agent tails it** — `registry` có `offset` tiến lên
3. **ES indexes it** — `acked > 0`, `dropped = 0`, search KQL thấy

Chỉ 1/3 không đủ. Chỉ 2/3 là pipeline "half-open" — nguy hiểm nhất vì tưởng đã giám sát.

---

## 6. Checklist phòng tránh (SOC/DevOps)

| # | Hành động | Tần suất |
|---|---|---|
| 1 | `timedatectl` so UTC giữa host sinh log và ES cluster | Sau mỗi deploy |
| 2 | `elastic-agent status` + `beat_metrics.json` kiểm `dropped == 0` | Hàng ngày |
| 3 | Test một event "canary" vào mỗi data stream mới | Sau mỗi integration mới |
| 4 | KQL alert: `libbeat.output.events.dropped > 0` | Continuous |
| 5 | KQL alert: `message: "Failed to index"` hoặc `"timestamp_error"` | Continuous |
| 6 | Không đặt `@timestamp` ở client-side cho log pipeline; để ES gán khi ingest | Permanent |
| 7 | Verify `php -v` bằng `apt changelog` / `npm audit` thay vì version number | Khi vá CVE |

---

## 7. Tóm tắt một dòng

**Agent "healthy", log tấn công có trên host, nhưng ES drop âm thầm 100% event vì
clock skew 7 giờ làm `@timestamp` rơi ngoài writable window — root cause đã fix bằng
cách đồng bộ UTC + force rollover 50 data streams; bài học: giám sát phải giám sát
chính hệ thống giám sát, và đọc `agent diagnostics` là chẩn đoán nhanh nhất.**

---

## Phụ lục — Các lệnh debug tái sử dụng

```bash
# A. Log tồn tại trên host?
grep -c '"POST' /var/log/apache2/other_vhosts_access.log

# B. Agent tail gì + tới đâu?
/opt/Elastic/Agent/elastic-agent diagnostics -f /tmp/ad.zip
unzip -o /tmp/ad.zip -d /tmp/ad
grep -A3 paths /tmp/ad/components/log-default/beat-rendered-config.yml
tar -xzf /tmp/ad/components/log-default/registry.tar.gz -C /tmp/r
cat /tmp/r/registry/filebeat/*.json | head -20   # so offset với file size thật

# C. Pipeline còn sống?
python3 -c "
import json,glob
for f in glob.glob('/tmp/ad/components/*/beat_metrics.json'):
    d=json.load(open(f)); lb=d.get('libbeat',{}); o=lb.get('output',{})
    print(f.split('/')[3],'| acked:',o.get('events',{}).get('acked'),
          '| dropped:',o.get('events',{}).get('dropped'))"

# D. Lỗi ES cụ thể?
grep 'error' /opt/Elastic/Agent/data/elastic-agent-*/logs/events/*.ndjson | tail -5

# E. Force rollover
curl -k -u elastic:*** -X POST 'https://ES_HOST:9200/<data_stream>/_rollover'
```
