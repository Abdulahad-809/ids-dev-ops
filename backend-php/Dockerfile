# PHP backend: Composer build stage -> PHP 8.3 + Apache runtime.

# ---- 1. install Composer dependencies (no dev tools in the image) ----
FROM composer:2 AS vendor
WORKDIR /app
COPY composer.json composer.lock ./
RUN composer install --no-dev --no-interaction --no-progress --prefer-dist \
      --no-scripts --no-autoloader --ignore-platform-reqs
COPY src/ src/
RUN composer dump-autoload --no-dev --optimize --classmap-authoritative

# ---- 2. runtime ----
FROM php:8.3-apache

ENV APACHE_DOCUMENT_ROOT=/var/www/html/public \
    DB_PATH=/var/www/data/sentinel.sqlite \
    ML_SERVICE_URL=http://ml-service:5000

RUN a2enmod rewrite headers \
 && sed -ri 's!/var/www/html!${APACHE_DOCUMENT_ROOT}!g' /etc/apache2/sites-available/*.conf \
 && sed -ri 's!AllowOverride None!AllowOverride All!g' /etc/apache2/apache2.conf \
 && echo 'ServerName localhost' > /etc/apache2/conf-enabled/servername.conf \
 && echo 'ServerTokens Prod' >> /etc/apache2/conf-enabled/servername.conf \
 && mv "$PHP_INI_DIR/php.ini-production" "$PHP_INI_DIR/php.ini"

COPY docker/php.ini "$PHP_INI_DIR/conf.d/zz-sentinel.ini"

WORKDIR /var/www/html
COPY --from=vendor /app/vendor/ vendor/
COPY src/ src/
COPY public/ public/

RUN mkdir -p /var/www/data && chown -R www-data:www-data /var/www/data

EXPOSE 80
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
  CMD php -r 'exit(@file_get_contents("http://localhost/api/health") === false ? 1 : 0);'
