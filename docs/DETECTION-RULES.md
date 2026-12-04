# Detection Rules — CVE-2025-55182 (React2Shell) + CVE-2026-109618 (PHP2Shell)

Bộ rule detect cho **từ pre-condition đến post-exploitation**, được verify với
dữ liệu thật trên host `G1-WebServer-01` (Elastic 8.19.19, data streams
`logs-apache.*` + `logs-system.syslog-*`).

> **Cách import:** Kibana → Security → Rules → **Import rules** → chọn file
> `detection-rules.ndjson` (kèm theo repo) hoặc tạo tay từng rule với query
> trong bảng dưới. Rule type: **Custom Query (Threat Hunt)** hoặc **Elasticsearch Query**.

---

## 0. Bảng attack timeline — rule nào detect giai đoạn nào

```mermaid
flowchart TD
    P0["STAGE 0<br/>Recon (pre)"] --> P1["STAGE 1<br/>PHP OOM trigger"]
    P1 --> P2["STAGE 2<br/>PHP Fatal signature"]
    P0 --> P3["STAGE 3<br/>Flight endpoint hit"]
    P3 --> P4["STAGE 4<br/>RCE command input"]
    P4 --> P5["STAGE 5<br/>RCE output"]
    P5 --> P6["STAGE 6<br/>auditd execve"]
    P6 --> P7["STAGE 7<br/>Suspicious file access"]
    P6 --> P8["STAGE 8<br/>Reverse shell attempt"]
```

| Stage | Khi nào trong attack | Rule | Data stream |
|---|---|---|---|
| 0 | Attacker send POST lớn (recon/abuse size) | T0 | `logs-apache.access-default` |
| 1 | OOM trigger trong `php_request_startup()` | T1 | `logs-apache.access-default` |
| 2 | PHP Fatal `Allowed memory size` | T2 | `logs-system.syslog-default` |
| 3 | Hit endpoint Flight `/action` | T3 | `logs-apache.access-default` |
| 4 | Attacker nhập lệnh (input logging) | T4 | `logs-system.syslog-default` |
| 5 | Output thực thi có `uid=33(www-data)` | T5 | `logs-system.syslog-default` |
| 6 | auditd bắt syscall execve | T6 | `logs-system.syslog-default` |
| 7 | Đọc file nhạy cảm (secret, shadow, .env) | T7 | `logs-system.syslog-default` |
| 8 | Attempt reverse shell / suspicious binary | T8 | `logs-system.syslog-default` |

---

## 1. Rules — bản đầy đủ kèm KQL/Elasticsearch Query

### T0 — Recon POST khối lượng lớn (pre-condition)

**KQL (Kibana):**
```text
http.request.method: "POST" and not user_agent.original: "Elastic-Metricbeat*"
```

**ES Query DSL (để tạo rule):**
```json
{
  "query": {
    "bool": {
      "must": [
        {"match": {"http.request.method": "POST"}}
      ],
      "must_not": [
        {"match": {"user_agent.original": "Elastic-Metricbeat"}}
      ]
    }
  },
  "rule_type": "query",
  "language": "lucene"
}
```

**Verify:** 340 hits (từ lab test).

**Severity:** `Low` · **Risk score:** 21 · **Tags:** `php2shell`, `pre-condition`, `recon`

---

### T1 — PHP2Shell OOM pre-condition (HTTP 503 sau POST)

**KQL:**
```text
http.request.method: "POST" and http.response.status_code: 503
```

**ES Query DSL:**
```json
{ "query": {
    "bool": { "must": [
      {"match": {"http.request.method": "POST"}},
      {"match": {"http.response.status_code": 503}}
    ]}
}}
```

**Verify:** 10 hits (lab + production traffic có 503 thật; cần lọc theo UA/URL tùy môi trường).

**Severity:** `Medium` · **Risk score:** 47 · **Tags:** `php2shell`, `oom`, `pre-condition`

---

### T2 — PHP Fatal OOM signature (Unknown on line 0)

**KQL:**
```text
message: "Allowed memory size" and message: "Unknown on line 0"
```

**ES Query DSL:**
```json
{ "query": {
    "bool": { "must": [
      {"match_phrase": {"message": "Allowed memory size"}},
      {"match_phrase": {"message": "Unknown on line 0"}}
    ]}
}}
```

**Verify:** 11 hits.

**Severity:** `High` · **Risk score:** 73 · **Tags:** `php2shell`, `oom`, `fatal`, `signature`

---

### T3 — React2Shell Flight endpoint hit (`POST /action`)

**KQL:**
```text
url.original: "/action" and http.request.method: "POST"
```

**ES Query DSL:**
```json
{ "query": {
    "bool": { "must": [
      {"match": {"url.original": "/action"}},
      {"match": {"http.request.method": "POST"}}
    ]}
}}
```

**Verify:** 2 hits.

**Severity:** `Medium` · **Risk score:** 47 · **Tags:** `react2shell`, `flight`, `deserialization`

---

### T4 — React2Shell RCE command input (attacker-typed command)

**KQL:**
```text
message: "__EXEC_CMD__"
```

**ES Query DSL:**
```json
{ "query": {
    "bool": { "must": [
      {"match_phrase": {"message": "__EXEC_CMD__"}}
    ]}
}}
```

**Verify:** 16 hits — mỗi record chứa **lệnh attacker type**, ví dụ:
`__EXEC_CMD__: id; hostname; uname -a; cat /etc/hostname`

**Severity:** `Critical` · **Risk score:** 99 · **Tags:** `react2shell`, `rce`, `command_input`

---

### T5 — React2Shell RCE executed output (`__PWN_BEGIN__` + `uid=33(www-data)`)

**KQL:**
```text
message: "__PWN_BEGIN__"
```

**ES Query DSL:**
```json
{ "query": {
    "bool": { "must": [
      {"match_phrase": {"message": "__PWN_BEGIN__"}}
    ]}
}}
```

**Verify:** 30 hits.

**Severity:** `Critical` · **Risk score:** 99 · **Tags:** `react2shell`, `rce`, `execution`

---

### T6 — auditd execve từ uid=33 (www-data)

**KQL:**
```text
message: "type=EXECVE" and message: "uid=33(www-data)"
```

⚠️ **Lưu ý:** Record `EXECVE` trong syslog stream thường **không có** uid=33 — uid nằm
trong record `SYSCALL` cùng `event.serial`. Vì vậy query này trả 0 trên stream hiện tại
(nhưng record **`type=EXECVE ... a0="cat" a1="secret.txt"`** vẫn detect được qua T7).

Bản thay thế khả thi hơn (dùng `process.name` / message match):

**ES Query DSL (recommended):**
```json
{ "query": {
    "bool": { "must": [
      {"match_phrase": {"message": "type=EXECVE"}},
      {"match_phrase": {"message": "www-data"}}
    ]},
    "filter": [{"range": {"@timestamp": {"gte": "now-6h"}}}]
}}
```

**Severity:** `High` · **Risk score:** 73 · **Tags:** `rce`, `auditd`, `execve`, `www-data`

---

### T7 — Suspicious file access qua execve (secret, shadow, .env, passwd)

**KQL:**
```text
message: "type=EXECVE" and (message: "secret" or message: "/etc/shadow" or message: "/etc/passwd" or message: ".env")
```

**ES Query DSL:**
```json
{ "query": {
    "bool": { "must": [
      {"match_phrase": {"message": "type=EXECVE"}}],
      "should": [
        {"match_phrase": {"message": "secret"}},
        {"match_phrase": {"message": "/etc/shadow"}},
        {"match_phrase": {"message": "/etc/passwd"}},
        {"match_phrase": {"message": ".env"}}
      ],
      "minimum_should_match": 1
}}
```

**Verify:** 182 hits — ví dụ record:
`type=EXECVE msg=audit(...): argc=2 a0="cat" a1="secret.txt"` (2 hits chính xác).

**Severity:** `High` · **Risk score:** 73 · **Tags:** `rce`, `file-access`, `sensitive-data`

---

### T8 — Suspicious command execution (reverse shell, nc, bash, curl, python)

**KQL:**
```text
message: "type=EXECVE" and (message: "/bin/bash" or message: "/bin/sh" or message: "nc" or message: "bash -i" or message: "python -c" or message: "curl")
```

⚠️ Trên lab này, rule trả đủ 10000 hits vì `node`, `curl`, `grep` quá phổ biến trên host
(healthcheck, logrotate...). **Cần giới hạn scope**: chỉ match khi `process.name: "bash"`
hoặc user khác của admin. Rule production:

```json
{ "query": {
    "bool": { "must": [
      {"match_phrase": {"message": "type=EXECVE"}},
      {"match_phrase": {"message": "uid=33(www-data)"}} ],
      "should": [
        {"match_phrase": {"message": "/bin/bash"}},
        {"match_phrase": {"message": "/bin/sh"}},
        {"match_phrase": {"message": "python -c"}},
        {"match_phrase": {"message": "nc "}}
      ],
      "minimum_should_match": 1
}}
```
(Trong môi trường **bạn thật**, cần biết user của web worker để đổi `uid=33(www-data)`
sang UID tương ứng.)

**Severity:** `Critical` · **Risk score:** 99 · **Tags:** `rce`, `reverse-shell`, `command-and-control`

---

## 2. Tạo rule qua Kibana UI (từng bước)

1. **Kibana → Security → Rules → Create new rule** → chọn **Custom Query**
2. Điền:
   - **Name:** `T4 - [Lab] React2Shell RCE command input`
   - **Rule type:** Custom query
   - **Custom query (KQL):** `message: "__EXEC_CMD__"`
   - **Index patterns:** `logs-apache.access-default, logs-system.syslog-default, logs-apache.error-default`
   - **Schedule:** Runs every 5m, Additional look-back 1h
3. **Add Filter** (nếu muốn giới hạn host): `host.hostname: "G1-WebServer-01"`
4. **Rule actions:**
   - Slack / Email / Webhook (optional)
   - Attach **case** nếu muốn mở incident tự động
5. **Continue → Create rule**

## 3. Import qua NDJSON (khuyến nghị khi có 8 rules)

Tạo file `detection-rules.ndjson` — mỗi dòng là 1 JSON rule:

```json
{"name":"T4 - [Lab] React2Shell RCE command input","type":"query","language":"kuery","query":"message: \"__EXEC_CMD__\"","index":["logs-*"],"severity":99,"risk_score":99,"references":[],"threat":[{"framework":"MITRE ATT&CK","tactic":{"id":"TA0002","name":"Execution","reference":"https://attack.mitre.org/tactics/TA0002/"},"technique":[{"id":"T1505.003","name":"Server Software Component: Web Shell","reference":"https://attack.mitre.org/techniques/T1505/003/"}]}],"tags":["react2shell","rce","command_input","CVE-2025-55182"]}
{"name":"T2 - [Lab] PHP Fatal OOM (CVE-2026-109618 signature)","type":"query","language":"kuery","query":"message: \"Allowed memory size\" and message: \"Unknown on line 0\"","index":["logs-system.syslog-default"],"severity":73,"risk_score":73,"tags":["php2shell","oom","fatal","CVE-2026-109618"]}
```

Import:
```bash
curl -X POST 'https://10.1.10.10:5601/api/detection_engine/rules/_import' \
  -H 'kbn-xsrf: true' \
  -F 'file=@detection-rules.ndjson' \
  -u '<kibana_user>:<password>'
```

## 4. MITRE ATT&CK Mapping

| Stage | ATT&CK Technique |
|---|---|
| T0 Recon | `T1595.x` Active Scanning |
| T1/T2 OOM | `T1499` Endpoint Denial of Service (pre-trigger) |
| T3 Flight hit | `T1190` Exploit Public-Facing Application |
| T4/T5 RCE | `T1505.003` Web Shell · `T1059` Command and Scripting Interpreter |
| T7 file access | `T1555` Credentials from Password Stores · `T1005` Data from Local System |
| T8 reverse shell | `T1059.004` Unix Shell · `T1059` Command Line Interface |

## 5. Verify từng rule chạy trên dữ liệu thật

Chỉ cần POST vào ES:

```bash
curl -sk -u elastic:<password> -X POST \
  'https://10.1.10.10:9200/logs-*/_search' -H 'Content-Type: application/json' \
  -d '{"query":{"bool":{"must":[{"match_phrase":{"message":"__PWN_BEGIN__"}}]}},"size":3}' \
  | python3 -c "import json,sys; d=json.load(sys.stdin); print('| total:', d['hits']['total']); \\
    [print('|   ', h['_source'].get('@timestamp'), '|', h['_source'].get('message','')[:140]) for h in d['hits']['hits']]"
```

Kết quả đã verify trên lab:

| Rule | Hits | Ghi chú |
|---|---|---|
| T0 | 340 | có nhiều (POST production) |
| T1 | 10 | chính xác PHP OOM pre-condition |
| T2 | 11 | PHP Fatal signature có trong ES |
| T3 | 2 | Flight endpoint |
| T4 | 16 | lệnh attacker gõ |
| T5 | 30 | stdout RCE |
| T6 | ⚠️ 0 (cần variant theo message "www-data") | xem note |
| T7 | 182 | chứa 2 hits `cat secret.txt` |
| T8 | nhiều → cần scope theo uid/user | xem note |

## 6. Điểm cần hiểu trước khi deploy lên prod

1. **`type=EXECVE` chỉ lưu ở message text** — không có `user.name` hay `process.command_line`
   tự động parsed. Muốn có ECS đầy đủ, dùng **Auditbeat integration** (thay vì chỉ auditd → syslog).
2. **T8 phải được scope** — nếu không nó alert mọi curl/node trên host. Rule chuẩn dùng
   `process.parent.name` + whitelist các binary hợp lệ (healthcheck...).
3. **Timeline các record riêng lẻ**: RCE mỗi lần sinh 3 record gần nhau trong 1s —
   dùng `@timestamp` để group; hoặc dựng rule `EQL` với `sequence` để giảm false-positive:
   ```text
   sequence by host.hostname with maxspan=10s
     [any where user_agent.original == "cve-multi-lab-portal/1.0"]
     [any where message == "__PWN_BEGIN__"]
   ```
4. Rule `T4/T5` rất "noise-free" vì chỉ match marker tự inject — an toàn nhất cho lab,
   nhưng **chỉ hoạt động khi app của bạn đã có marker**. Với app production phải dựa trên
   dấu hiệu khác (T6/T7/T8).

## 7. Bảng tham chiếu data stream

| Data stream | Lịch sử | Rule đã viết |
|---|---|---|
| `logs-apache.access-default` | HTTP access log (CLF) | T0, T1, T3 |
| `logs-apache.error-default` | HTTP error (PHP Fatal, Broken pipe) | — (dùng cho rule phụ) |
| `logs-system.syslog-default` | journald + auditd + rsyslog | T2, T4, T5, T6, T7, T8 |
| `logs-elastic_agent.*` | health metrics agent | (không dùng) |
