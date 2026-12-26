#!/bin/sh
# 一键起原型链污染靶场。classic builder 绕开本机 buildx 沙箱问题。
set -e
cd "$(dirname "$0")"
DOCKER_BUILDKIT=0 COMPOSE_DOCKER_CLI_BUILD=0 docker compose -f compose.yml up -d --build
echo
echo "target: http://127.0.0.1:19510/"
echo "verify: python3 poc/verify.py"
