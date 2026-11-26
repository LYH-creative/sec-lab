#!/usr/bin/env bash
# =============================================================================
#  容器内启动：一个容器三个 JVM，共用 HeapdumpApp.class
#    8080 vuln      actuator 全开 + /actuator/env 明文 flag
#    8081 hidden    基础路径 /manage + env 打码，只能靠 heapdump
#    8082 patched   只留 health，heapdump 404
# =============================================================================
set -eu

CP="/app/classes"
FLAGS="/app/flags"

java -Xmx256m -cp "$CP" HeapdumpApp 8080 vuln    "$FLAGS" &
java -Xmx256m -cp "$CP" HeapdumpApp 8081 hidden  "$FLAGS" &
java -Xmx256m -cp "$CP" HeapdumpApp 8082 patched "$FLAGS" &

wait
