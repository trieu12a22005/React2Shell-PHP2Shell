#!/bin/bash
set -e
# Thu ProxyPassMatch thay FilesMatch SetHandler (dang bi van de khong forward body)
cat > /etc/apache2/sites-available/cvelab2.conf <<'CONF'
Listen 8082
<VirtualHost *:8082>
    ServerName php2shell.lab
    DocumentRoot /var/www/cvelab2
    ProxyPassMatch ^/(.*\.php)$ fcgi://127.0.0.1:9001/var/www/cvelab2/$1 disablereuse=on
    <Directory /var/www/cvelab2>
        Require all granted
    </Directory>
</VirtualHost>
CONF
apachectl configtest && systemctl restart apache2
sleep 2
echo "=== tiny POST ==="
curl -s -X POST -H 'Content-Type: multipart/form-data; boundary=--b' \
  --data-binary $'--b\r\nContent-Disposition: form-data; name="a"\r\n\r\nhello\r\n--b--\r\n' \
  http://127.0.0.1:8082/index.php