#!/usr/bin/env bash
# 一键启动 Swagger 未授权靶场的 4 个关卡（单进程多端口，纯 Python 标准库）
set -euo pipefail
cd "$(dirname "$0")"

mkdir -p .run
PY="$(command -v python3 || command -v python)"
pidfile=".run/all.pid"

if [ -f "$pidfile" ] && kill -0 "$(cat "$pidfile")" 2>/dev/null; then
  printf '  已在运行 (pid %s)\n' "$(cat "$pidfile")"
else
  "$PY" server.py --all > .run/all.log 2>&1 &
  echo $! > "$pidfile"
  printf '  启动 (pid %s)\n' "$!"
fi

echo
echo "  L1 默认暴露   http://127.0.0.1:19700/"
echo "  L2 隐藏分组   http://127.0.0.1:19701/"
echo "  L3 非标准路径 http://127.0.0.1:19702/"
echo "  L4 修复对照   http://127.0.0.1:19703/"
echo
echo "[*] 验证：python3 poc/verify.py"
