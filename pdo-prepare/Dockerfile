FROM php:8.1-apache

# pdo_mysql 走 mysqlnd，不需要额外系统库；官方镜像自带 php 源码与编译工具。
# 靶场要看到「真正发给 MySQL 的 SQL」和异常，所以打开错误显示。
RUN docker-php-ext-install pdo_mysql \
 && printf 'display_errors=On\nerror_reporting=E_ALL & ~E_DEPRECATED & ~E_NOTICE\n' \
    > /usr/local/etc/php/conf.d/zz-pdo-lab.ini

WORKDIR /var/www/html
