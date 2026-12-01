#!/bin/bash
# Chuyen lab sang chay bare-metal tren host (khong Docker).
# - RSC vulnerable : node tren host, port 4001, user www-data
# - PHP2Shell      : Apache vhost 8081 (mod_php)
# - Portal         : node tren host, port 8080
set -euo pipefail

echo "### 1. tat stack docker cu (giai phong 8080)"
cd /opt/cve-multi-lab
docker compose down >/dev/null 2>&1 || true

echo "### 2. quyen cho node app (www-data doc duoc)"
chown -R www-data:www-data /opt/cve-multi-lab/labs/react2shell
chmod -R u=rwX,g=rX /opt/cve-multi-lab/labs/react2shell

echo "### 3. thu muc PHP lab + secret demo"
mkdir -p /var/www/cvelab
cat > /var/www/cvelab/index.php <<'PHP'
<?php
$marker = '/tmp/boot_marker.log';
@file_put_contents($marker, sprintf("%s host=%s pid=%d php=%s sapi=%s\n",
    date('c'), gethostname(), getmypid(), PHP_VERSION, PHP_SAPI), FILE_APPEND);
header('Content-Type: text/plain; charset=utf-8');
echo "app-ok\nphp=" . PHP_VERSION . "\nsapi=" . PHP_SAPI . "\npid=" . getmypid()
   . "\nhost=" . gethostname() . "\nmemory_limit=" . ini_get('memory_limit') . "\n";
PHP
echo "RCE-tren-host (file demo doc duoc boi www-data)" > /var/www/cvelab/secret.txt
chown -R www-data:www-data /var/www/cvelab
chmod 644 /var/www/cvelab/secret.txt /var/www/cvelab/index.php

echo "### 4. Apache vhost port 8081"
cat > /etc/apache2/sites-available/cvelab.conf <<'CONF'
Listen 8081
<VirtualHost *:8081>
    ServerName cvelab.local
    DocumentRoot /var/www/cvelab
    <Directory /var/www/cvelab>
        Require all granted
    </Directory>
    php_admin_value memory_limit 16M
    php_admin_value display_errors Off
    php_admin_value log_errors On
</VirtualHost>
CONF
a2ensite cvelab >/dev/null
apachectl configtest
systemctl reload apache2

echo "### 5. systemd service: RSC vulnerable (node, 4001)"
cat > /etc/systemd/system/cve-rsc.service <<'UNIT'
[Unit]
Description=CVE-2025-55182 vulnerable RSC endpoint (bare metal)
After=network.target

[Service]
Type=simple
User=www-data
WorkingDirectory=/opt/cve-multi-lab/labs/react2shell
Environment=PORT=4001
ExecStart=/usr/bin/node --conditions=react-server server.js
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
UNIT

echo "### 6. systemd service: portal (node, 8080)"
cat > /etc/systemd/system/cve-portal.service <<'UNIT'
[Unit]
Description=CVE lab portal (bare metal)
After=network.target cve-rsc.service apache2.service

[Service]
Type=simple
User=www-data
WorkingDirectory=/opt/cve-multi-lab/portal
Environment=PORT=8080
Environment=REACT_LAB_URL=http://127.0.0.1:4001
Environment=PHP_LAB_URL=http://127.0.0.1:8081
Environment=PHP_PATCHED_URL=http://127.0.0.1:8081
ExecStart=/usr/bin/node server.js
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable --now cve-rsc cve-portal
sleep 3

echo "### 7. trang thai"
systemctl is-active cve-rsc cve-portal apache2
ss -ltn | grep -E ':(80|8080|8081|4001)\b'
echo "### 8. smoke"
curl -s http://127.0.0.1:4001/status | head -3
echo
curl -s http://127.0.0.1:8081/ | head -5
echo
curl -s -o /dev/null -w 'portal: HTTP %{http_code}\n' http://127.0.0.1:8080/api/labs
echo DONE
