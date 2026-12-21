FROM php:8.3-apache
RUN docker-php-ext-install pdo_mysql && mkdir /var/www/cache && chown www-data:www-data /var/www/cache && chmod 700 /var/www/cache && cp "$PHP_INI_DIR/php.ini-production" "$PHP_INI_DIR/php.ini" && echo 'expose_php=Off' > "$PHP_INI_DIR/conf.d/memo.ini"
COPY memo_service/ /var/www/memo_service/
COPY httpdocs/ /var/www/html/
COPY init.php start.sh /var/www/
RUN sed -i 's/\r$//' /var/www/start.sh
EXPOSE 8080
CMD ["sh","/var/www/start.sh"]
