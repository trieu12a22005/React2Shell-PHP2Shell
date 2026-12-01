#!/bin/bash
set -e
# listen.acl_users de www-data (Apache) ket noi socket thay doi ownership khong du
cat > /opt/php84/etc/php-fpm.conf <<'FPM'
[global]
pid = /opt/php84/php-fpm.pid
error_log = /opt/php84/php-fpm.log
[www]
user = www-data
group = www-data
listen = /run/php84-fpm.sock
listen.owner = www-data
listen.group = www-data
listen.mode = 0660
pm = dynamic
pm.max_children = 20
pm.start_servers = 6
pm.min_spare_servers = 2
pm.max_spare_servers = 10
php_admin_value[memory_limit] = 16M
php_admin_value[post_max_size] = 64M
php_admin_value[max_file_uploads] = 1000
php_admin_value[max_input_vars] = 10000
php_admin_value[max_input_nesting_level] = 64
php_admin_value[display_errors] = Off
php_admin_value[log_errors] = On
php_admin_value[error_log] = /var/log/php84-cvelab-error.log
FPM
systemctl restart php84-fpm
sleep 2
ls -la /run/php84-fpm.sock
curl -s -o /dev/null -w 'GET: %{http_code}\n' http://127.0.0.1:8082/index.php
curl -s -X POST -H 'Content-Type: multipart/form-data; boundary=--b' \
  --data-binary $'--b\r\nContent-Disposition: form-data; name="a"\r\n\r\nhi\r\n--b--\r\n' \
  -o /dev/null -w 'tiny POST: %{http_code}\n' http://127.0.0.1:8082/index.php
echo "=== 100k header OOM ==="
sed -i 's/range(40000)/range(100000)/' /tmp/oom100k.py
python3 /tmp/oom100k.py
tail -2 /var/log/php84-cvelab-error.log