#!/usr/bin/env bash
# 停止 Swagger 靶场
set -u
cd "$(dirname "$0")"

for pidfile in .run/*.pid; do
  [ -f "$pidfile" ] || continue
  pid="$(cat "$pidfile")"
  if kill -0 "$pid" 2>/dev/null; then
    kill "$pid" && printf '[*] 已停止 %s (pid %s)\n' "$(basename "$pidfile" .pid)" "$pid"
  fi
  rm -f "$pidfile"
done
