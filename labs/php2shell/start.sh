#!/bin/sh
# start-lab.sh — cho phep doi cong listen trong container (mac dinh 80).
set -e

PORT="${LAB_PORT:-80}"
ROLE="${LAB_ROLE:-unknown}"

if [ "$PORT" != "80" ]; then
  sed -i "s/^Listen 80$/Listen ${PORT}/" /etc/apache2/ports.conf
  sed -i "s/<VirtualHost \*:80>/<VirtualHost *:${PORT}>/" /etc/apache2/sites-available/000-default.conf
fi

# Bo canh bao AH00558
grep -q '^ServerName' /etc/apache2/apache2.conf || echo "ServerName lab.local" >> /etc/apache2/apache2.conf

echo "[php2shell] role=${ROLE} php=$(php -r 'echo PHP_VERSION;') port=${PORT} sapi=apache2handler" >&2

exec apache2-foreground
