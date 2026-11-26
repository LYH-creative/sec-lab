#!/usr/bin/env bash
# =============================================================================
#  一键启动 Tomcat 注入靶场（构建 + 启动 + 铺环境）
# =============================================================================
#  和根 lab.sh / log4shell/up.sh 同样的 buildx 三级回退，
#  规避 macOS 上 ~/.docker/buildx 不可写导致的
#  "failed to update builder last activity time: operation not permitted"。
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
