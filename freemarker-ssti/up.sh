#!/usr/bin/env bash
# =============================================================================
#  一键启动 FreeMarker 模板注入靶场（构建 + 启动 + 就绪检查）
# =============================================================================
#  本机 buildx 默认会因 ~/.docker/buildx 不可写报 operation not permitted，
#  沿用其他靶场的三级回退，不用手动拼 BUILDX_CONFIG。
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
for i in $(seq 1 30); do
    if curl -fsS http://127.0.0.1:19380/health >/dev/null 2>&1 \
       && curl -fsS http://127.0.0.1:19381/health >/dev/null 2>&1 \
       && curl -fsS http://127.0.0.1:19382/health >/dev/null 2>&1; then
        say "就绪："
        say "  L1/L2/L4  vuln     http://127.0.0.1:19380/"
        say "  L3        filtered http://127.0.0.1:19381/"
        say "  L5        patched  http://127.0.0.1:19382/"
        exit 0
    fi
    sleep 1
done
say "超时：服务未在 30 秒内就绪，检查 docker logs freemarker-ssti-app"
exit 1
