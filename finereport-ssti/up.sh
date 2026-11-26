#!/usr/bin/env bash
# =============================================================================
#  一键启动帆软模板注入靶场（构建 + 启动 + 初始化）
# =============================================================================
#  本机 buildx 默认会因 ~/.docker/buildx 不可写报 operation not permitted，
#  这里沿用 log4shell/up.sh 的三级回退，不用手动拼 BUILDX_CONFIG。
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

./setup.sh
