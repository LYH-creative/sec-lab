#!/usr/bin/env bash
# =============================================================================
#  帆软模板注入靶场 · 容器内启动脚本
# =============================================================================
#
#  一个容器跑三个 JVM，共用同一份 Main.class，区别只在 mode：
#    8080 vuln     无过滤                      L1 / L2 / L4
#    8081 filtered 天真黑名单                  L3
#    8082 patched  ClassFilter + SQL 只读      L5
#
#  先跑一次 port=0 的短命进程初始化 FRDemo.db，再起三个服务。
#  否则三个 JVM 同时 DROP/CREATE 表会抢 SQLite 文件锁，后起来的直接崩。
# =============================================================================
set -eu

# sqlite-jdbc 运行时依赖 slf4j-api，缺了会 NoClassDefFoundError
CP="/app/classes:/app/lib/sqlite-jdbc.jar:/app/lib/slf4j-api.jar"

java -cp "$CP" Main 0 vuln init

java -cp "$CP" Main 8080 vuln     vuln-19180     no-init &
java -cp "$CP" Main 8081 filtered filtered-19181 no-init &
java -cp "$CP" Main 8082 patched  patched-19182  no-init &

wait
