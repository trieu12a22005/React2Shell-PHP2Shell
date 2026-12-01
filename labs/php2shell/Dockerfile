# PHP2Shell lab: Apache mod_php — SAPI duy nhat da duoc chung minh bi khai thac.
# Doi PHP_BASE de co ban dinh (8.4.26) hoac da va (8.4.27).
ARG PHP_BASE=php:8.4.26-apache
FROM ${PHP_BASE}

LABEL org.opencontainers.image.title="cve-2026-109618-lab" \
      org.opencontainers.image.description="PHP2Shell local study lab (vulnerable on purpose)"

COPY app/ /var/www/html/
COPY lab.ini /usr/local/etc/php/conf.d/zz-lab.ini
COPY apache-lab.conf /etc/apache2/conf-enabled/zz-lab.conf
COPY start.sh /usr/local/bin/start-lab.sh
RUN chmod +x /usr/local/bin/start-lab.sh

EXPOSE 80
CMD ["/usr/local/bin/start-lab.sh"]
