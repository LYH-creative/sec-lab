#!/usr/bin/env bash
# =============================================================================
#  帆软模板注入靶场初始化：等服务就绪 + 清掉上一轮的 shell
#  可重复执行；每次练习前跑一遍，保证从干净状态开始。
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")"

say() { printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok()  { printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn(){ printf '\033[33m[!]\033[0m %s\n' "$*" >&2; }

say "等待三个 JVM 就绪 ..."
for p in 19180 19181 19182; do
  ready=0
  for i in $(seq 1 30); do
    if curl -fsS --max-time 2 "http://127.0.0.1:$p/health" >/dev/null 2>&1; then
      ready=1
      break
    fi
    sleep 1
  done
  [ "$ready" -eq 1 ] || {
    warn "端口 $p 没起来，先看日志：docker logs finereport-ssti-app"
    exit 1
  }
done

# 上一轮 L4 写出的 shell 文件，只删这一个具体文件
if [ -f app/webroot/shell.cpt ]; then
  rm -f app/webroot/shell.cpt
  say "已清理上一轮的 shell.cpt"
fi

echo
ok "就绪："
echo "   L1/L2/L4  vuln     http://127.0.0.1:19180/"
echo "   L3        filtered http://127.0.0.1:19181/"
echo "   L5        patched  http://127.0.0.1:19182/"
echo
echo "   从 python3 finereport-ssti/poc/01_probe.py 开始；先自己打，卡住再对答案。"
