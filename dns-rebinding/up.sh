#!/bin/sh
# 一键起 DNS 重绑定靶场。
# 本机 buildx 活动文件会被沙箱拦，用 classic builder 绕开（同 egress-beacon 的坑）。
set -e
cd "$(dirname "$0")"
DOCKER_BUILDKIT=0 COMPOSE_DOCKER_CLI_BUILD=0 docker compose -f compose.yml up -d --build
echo
echo "targets:"
echo "  victim  http://127.0.0.1:19500/"
echo "  dns udp 127.0.0.1:19553  (A/TXT for rebind.lab)"
echo "  dns ctl http://127.0.0.1:19581/state"
echo
echo "verify:  python3 poc/verify.py"
