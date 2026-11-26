#!/bin/sh
# 按 MODE 选驱动 jar。不能用 /app/lib/* 通配：8.x 和 5.x 的
# META-INF/services/java.sql.Driver 会同时注册，DriverManager 可能挑错版本。
set -eu

case "${MODE:-vuln8}" in
  vuln5) DRIVER_JAR=/app/lib/mysql-5.jar ;;
  safe)  DRIVER_JAR=/app/lib/mysql-8.jar ;;
  *)     DRIVER_JAR=/app/lib/mysql-8.jar ;;
esac

exec java -cp "/app/classes:${DRIVER_JAR}:/app/lib/commons-collections-3.1.jar" \
     VictimApp "${MODE:-vuln8}"
