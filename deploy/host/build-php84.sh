#!/bin/bash
# Build PHP 8.4.26 upstream (VULNERABLE cho CVE-2026-109618) thanh php-fpm
# chay song song voi Apache cua ban, vhost rieng 8082. KHONG dong vao site :80.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

echo "### 1. build deps"
apt-get install -y -qq build-essential autoconf bison re2c pkg-config >/dev/null

echo "### 2. tai php-8.4.26"
mkdir -p /usr/src && cd /usr/src
[ -d php-src-8.4.26 ] || (curl -sL https://github.com/php/php-src/archive/refs/tags/php-8.4.26.tar.gz | tar -xz -C /usr/src \
  && mv php-src-php-8.4.26 php-src-8.4.26)
cd php-src-8.4.26
[ -f configure ] || ./buildconf --force >/dev/null 2>&1

echo "### 3. configure (tieu chuan toi thieu: fpm + cli)"
./configure --prefix=/opt/php84 \
  --disable-all --enable-cli --enable-fpm \
  --without-pear --without-valgrind --disable-phpdbg \
  --with-fpm-user=www-data --with-fpm-group=www-data \
  --with-config-file-path=/etc/php84 --with-config-file-scan-dir=/etc/php84/conf.d \
  >/tmp/php84-configure.log 2>&1 || { tail -20 /tmp/php84-configure.log; exit 1; }

echo "### 4. make -j$(nproc) (0-15 phut)"
make -j"$(nproc)" >/tmp/php84-make.log 2>&1 || { tail -20 /tmp/php84-make.log; exit 1; }

echo "### 5. install"
make install >/dev/null
mkdir -p /etc/php84/conf.d
/opt/php84/bin/php -v

echo "### 6. php-fpm pool 9001"
mkdir -p /opt/php84/etc
cat > /opt/php84/etc/php-fpm.conf <<'FPM'
[global]
pid = /opt/php84/php-fpm.pid
error_log = /opt/php84/php-fpm.log
[www]
user = www-data
group = www-data
listen = 127.0.0.1:9001
pm = dynamic
pm.max_children = 4
pm.start_servers = 2
pm.min_spare_servers = 1
pm.max_spare_servers = 2
php_admin_value[enable_post_data_reading] = On
php_admin_value[always_populate_raw_post_data] = On
php_admin_value[memory_limit] = 16M
php_admin_value[post_max_size] = 64M
php_admin_value[max_file_uploads] = 1000
php_admin_value[max_input_vars] = 10000
php_admin_value[max_input_nesting_level] = 64
php_admin_value[display_errors] = Off
php_admin_value[log_errors] = On
php_admin_value[error_log] = /var/log/php84-cvelab-error.log
FPM
touch /var/log/php84-cvelab-error.log
chown www-data:www-data /var/log/php84-cvelab-error.log

echo "### 7. systemd php-fpm + docroot + vhost 8082"
cat > /etc/systemd/system/php84-fpm.service <<'UNIT'
[Unit]
Description=PHP 8.4.26 upstream FPM (CVE-2026-109618 lab)
After=network.target

[Service]
Type=simple
ExecStart=/opt/php84/sbin/php-fpm --nodaemonize --fpm-config /opt/php84/etc/php-fpm.conf
Restart=on-failure

[Install]
WantedBy=multi-user.target
UNIT

mkdir -p /var/www/cvelab2
cat > /var/www/cvelab2/index.php <<'PHP'
<?php
$marker = '/tmp/boot_marker2.log';
@file_put_contents($marker, sprintf("%s host=%s pid=%d php=%s sapi=%s\n",
    date('c'), gethostname(), getmypid(), PHP_VERSION, PHP_SAPI), FILE_APPEND);
header('Content-Type: text/plain; charset=utf-8');
echo "app-ok\nphp=" . PHP_VERSION . "\nsapi=" . PHP_SAPI . "\npid=" . getmypid()
   . "\nhost=" . gethostname() . "\nmemory_limit=" . ini_get('memory_limit') . "\n";
PHP
echo "PHP2Shell-RCE-tren-host-G1-WebServer-01 (doc duoc boi www-data)" > /var/www/cvelab2/secret.txt
chown -R www-data:www-data /var/www/cvelab2

cat > /etc/apache2/sites-available/cvelab2.conf <<'CONF'
Listen 8082
<VirtualHost *:8082>
    ServerName php2shell.lab
    DocumentRoot /var/www/cvelab2
    <FilesMatch \.php$>
        SetHandler "proxy:fcgi://127.0.0.1:9001"
    </FilesMatch>
    <Directory /var/www/cvelab2>
        Require all granted
    </Directory>
</VirtualHost>
CONF
a2enmod proxy_fcgi setenvif >/dev/null 2>&1 || true
a2ensite cvelab2 >/dev/null
apachectl configtest
systemctl daemon-reload
systemctl enable --now php84-fpm
systemctl reload apache2
sleep 1

echo "### 8. smoke"
ss -ltn | grep -E ':(9001|8082)\b' | awk '{print $4}'
curl -s http://127.0.0.1:8082/ | head -6
echo DONE
