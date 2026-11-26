#!/usr/bin/env bash
# =============================================================================
#  一键启动 /heapdump 靶场（构建 + 启动 + 就绪检查）
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")"

say() { printf '\033[36m[*]\033[0m %s\n' "$*"; }

up() { docker compose -f compose.yml up -d --build "$@"; }

if up; then
    :
else
    cfg="$(mktemp -d)/buildx"
    say "默认构建器失败，改用临时 buildx 状态目录重试"
    if BUILDX_CONFIG="$cfg" up; then
        :
    else
        say "仍失败，退回经典 builder"
        DOCKER_BUILDKIT=0 up
    fi
fi

say "等待服务就绪..."
for i in $(seq 1 40); do
    if curl -fsS http://127.0.0.1:19390/actuator/health >/dev/null 2>&1 \
       && curl -fsS http://127.0.0.1:19391/manage/health >/dev/null 2>&1 \
       && curl -fsS http://127.0.0.1:19392/actuator/health >/dev/null 2>&1; then
        say "就绪："
        say "  L1/L2 vuln    http://127.0.0.1:19390/"
        say "  L3/L4 hidden  http://127.0.0.1:19391/"
        say "  L5   patched  http://127.0.0.1:19392/"
        exit 0
    fi
    sleep 1
done
say "超时：服务未在 40 秒内就绪，检查 docker logs heapdump-app"
exit 1
