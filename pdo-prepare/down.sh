#!/bin/sh
# 停止靶场。加 -v 会连数据库卷一起删（初始化重跑）。
set -eu
cd "$(dirname "$0")"
if [ "${1:-}" = "-v" ]; then
    docker compose -f compose.yml down -v
else
    docker compose -f compose.yml down
fi
