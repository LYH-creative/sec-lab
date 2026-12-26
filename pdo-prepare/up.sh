#!/bin/sh
# 一键构建 + 启动 PDO 预处理失效靶场
set -eu

cd "$(dirname "$0")"

# 某些受限环境下 buildx 写不进 ~/.docker/buildx，把活动记录指到工作区
export BUILDX_CONFIG="$(pwd)/.buildx"
mkdir -p "$BUILDX_CONFIG"

# 镜像单独构建（见 README），启动只拉本机已有的 tag。
# 沙箱里 buildx 写不了活动记录，所以这里不强制 --build。
docker compose -f compose.yml up -d

echo
echo "靶场地址："
echo "  首页 + 快照   http://127.0.0.1:19100/"
echo "  L1 标识符拼接 http://127.0.0.1:19100/l1.php"
echo "  L2 只切开关   http://127.0.0.1:19100/l2.php"
echo "  L3 白名单修复 http://127.0.0.1:19100/l3.php"
echo
echo "一键验证：  python3 poc/exp.py"
