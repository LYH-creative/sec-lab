#!/usr/bin/env bash
# 一键构建并启动 RASP 绕过靶场。
set -e
cd "$(dirname "$0")"

docker compose up -d --build

echo
echo "RASP 绕过靶场 L1~L8 已启动："
for i in 1 2 3 4 5 6 7 8; do
  printf '  L%s  http://127.0.0.1:1890%s/\n' "$i" "$i"
done
echo
echo "一键验证全部关卡 : python3 poc/rasp_exp.py"
echo "查看某个 JVM 日志 : docker compose logs -f web"
