#!/bin/bash
ss -ltn | grep -E ':(80|8080|8081|8082|9001|4001) ' | awk '{print $4}' | sort | uniq
echo "=== smoke ==="
curl -s http://127.0.0.1:4001/status | head -2
curl -s http://127.0.0.1:8082/ | head -5
curl -s -o /dev/null -w 'portal: %{http_code}\n' http://127.0.0.1:8080/api/labs
curl -s http://127.0.0.1:8081/ | head -3