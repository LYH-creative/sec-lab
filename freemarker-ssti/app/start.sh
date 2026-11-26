#!/usr/bin/env bash
# =============================================================================
#  FreeMarker 靶场 · 容器内启动脚本
# =============================================================================
#
#  一个容器跑三个 JVM，共用 Main.class，区别只在 mode：
#    8080 vuln      UNRESTRICTED_RESOLVER + ?api       L1 / L2 / L4
#    8081 filtered  同 vuln + 关键字黑名单             L3
#    8082 patched   ALLOWS_NOTHING_RESOLVER + ?api关   L5
# =============================================================================
set -eu

CP="/app/classes:/app/lib/freemarker.jar:/app/lib/slf4j-api.jar"

java -cp "$CP" Main 8080 vuln     vuln-19380     &
java -cp "$CP" Main 8081 filtered filtered-19381 &
java -cp "$CP" Main 8082 patched  patched-19382  &

wait
