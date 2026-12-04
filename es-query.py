#!/usr/bin/env python3
"""es-query.py — Elasticsearch query kit.

Dùng để xem log từ Elastic không cần Kibana (chỉ cần ES credential).

Cách dùng:
  # 1. Tìm tất cả record RCE (đánh dấu __PWN_BEGIN__ / __EXEC_CMD__)
  python es-query.py --kw "__PWN_BEGIN__"
  python es-query.py --kw "__EXEC_CMD__"

  # 2. Tìm theo lệnh mà attacker type (nội dung của INPUT)
  python es-query.py --kw "cat secret.txt"

  # 3. Tìm PHP OOM pre-condition (HTTP 503, CVE-2026-109618)
  python es-query.py --kw "503" --index logs-apache.access-default

  # 4. Tìm dấu hiệu RCE qua auditd (execve)
  python es-query.py --kw "type=EXECVE" --index logs-system.syslog-default

  # 5. Search theo field cụ thể (user_agent, host, ...)
  python es-query.py --kw "cve-multi-lab-portal" --field user_agent.original

  # 6. Search gần n phút
  python es-query.py --kw "PWN" --since 30

Chạy trong Python với credential hard-code (bảo mật thấp — chỉ cho lab local):
    ES_HOST = "https://10.1.10.10:9200"
    USER = "elastic"
    PASS = "..."
"""
import argparse
import base64
import json
import ssl
import urllib.request
import urllib.error
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ES = "https://10.1.10.10:9200"
AUTH = "elastic:9RgTFME7n=mGDMCydT4z"
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
HDRS = {"Authorization": "Basic " + base64.b64encode(AUTH.encode()).decode(),
        "Content-Type": "application/json"}


def es(method, path, body=None):
    req = urllib.request.Request(ES + path, method=method, headers=HDRS,
                                 data=json.dumps(body).encode() if body else None)
    try:
        with urllib.request.urlopen(req, timeout=60, context=ctx) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        try:
            return json.loads(e.read())
        except Exception:
            return {}
    except Exception as e:
        return {"error": str(e)}


def run_query(kw, index, since_min, size, field):
    """Search keyword trong field hoặc full-text, có filter timestamp."""
    filt = [{"range": {"@timestamp": {"gte": f"now-{since_min}m"}}}]
    if field:
        mq = [{"match": {field: {"query": kw}}}]
    else:
        mq = [{"match_phrase": {"message": {"query": kw}}}]
    q = {"query": {"bool": {"must": mq, "filter": filt}},
         "size": size,
         "sort": [{"@timestamp": {"order": "desc"}}]}
    d = es("POST", f"/{index}/_search", q)
    hits = d.get("hits", {}).get("hits", [])
    total = d.get("hits", {}).get("total", {}).get("value", 0)
    print(f"[hits={total}] kw='{kw}' index='{index}' field='{field or 'message'}'")
    for h in hits:
        s = h["_source"]
        ts = s.get("@timestamp")
        ds = (s.get("data_stream") or {}).get("dataset", "-")
        msg = (s.get("message") or "")[:220]
        src_host = (s.get("host") or {}).get("hostname", "-")
        src_ip = ((s.get("source") or {}).get("address") or "-")
        ua = ((s.get("user_agent") or {}).get("original") or "-")[:35]
        http = s.get("http") or {}
        code = (http.get("response") or {}).get("status_code")
        url = (s.get("url") or {}).get("original") or "-"
        print(f"  ts={ts} | ds={ds} | host={src_host}")
        if code:
            print(f"    http: method={http.get('request',{}).get('method')} code={code} url={url} bytes={(http.get('response',{}).get('body',{}).get('bytes'))} ua={ua}")
        else:
            print(f"    msg: {msg}")
        if src_ip != "-":
            print(f"    src.ip: {src_ip}")


def list_data_streams():
    d = es("GET", "/_data_stream?filter_path=data_streams.name")
    for ds in d.get("data_streams", []):
        print(ds["name"])


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--kw", help="keyword phrase cần tìm trong message")
    p.add_argument("--index", default="logs-*", help="index/data-stream pattern (default logs-*)")
    p.add_argument("--since", type=int, default=360, help="minutes lookback (default 360 = 6h)")
    p.add_argument("--size", type=int, default=10, help="max records")
    p.add_argument("--field", help="search this specific field instead of message")
    p.add_argument("--list", action="store_true", help="list data streams")
    args = p.parse_args()

    if args.list:
        list_data_streams()
        return

    if not args.kw:
        print(__doc__)
        return

    run_query(args.kw, args.index, args.since, args.size, args.field)


if __name__ == "__main__":
    main()
