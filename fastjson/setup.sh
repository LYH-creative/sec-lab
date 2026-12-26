#!/usr/bin/env bash
# =============================================================================
#  Fastjson 靶场初始化：等服务就绪 + 清空上一轮事件
#  可重复执行；每次练习前跑一遍，保证 /events 是干净起点。
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")"

say() { printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok()  { printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn(){ printf '\033[33m[!]\033[0m %s\n' "$*" >&2; }

for f in flags/l2.flag flags/l3.flag; do
  [ -f "$f" ] || { warn "缺 $f"; exit 1; }
done

# 等 attacker 的 HTTP 起来（它同时托管 /events 和 .class）
ready=0
for i in $(seq 1 45); do
  if curl -fsS --max-time 2 http://127.0.0.1:19609/ >/dev/null 2>&1; then
    ready=1; break
  fi
  sleep 1
done
[ "$ready" -eq 1 ] || {
  warn "attacker 没起来，先跑：docker compose -f fastjson/compose.yml up -d --build"
  exit 1
}

# 等三个 JVM 都能应答（1.2.83 启动稍慢）
for p in 19600 19601 19602; do
  for i in $(seq 1 30); do
    curl -fsS --max-time 2 "http://127.0.0.1:$p/" >/dev/null 2>&1 && break
    sleep 1
  done
done

curl -fsS --max-time 3 http://127.0.0.1:19609/reset >/dev/null
ok "事件已清空"

echo
ok "就绪："
echo "   L1/L2  vuln      http://127.0.0.1:19600/   fastjson 1.2.24 · autoType 全开"
echo "   L3     bypass    http://127.0.0.1:19601/   fastjson 1.2.47 · 黑名单可绕过"
echo "   L4     patched   http://127.0.0.1:19602/   fastjson 1.2.83 · safeMode"
echo "   events           http://127.0.0.1:19609/events"
echo
echo "   从 python3 fastjson/poc/01_probe.py 开始；自己先打，卡住再对答案。"
