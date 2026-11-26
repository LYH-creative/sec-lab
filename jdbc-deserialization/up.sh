#!/bin/sh
# 一键构建 + 启动 JDBC 反序列化靶场
set -eu

cd "$(dirname "$0")"

# 某些受限环境下 buildx 写不进 ~/.docker/buildx，把活动记录指到工作区
export BUILDX_CONFIG="$(pwd)/../.buildx"
mkdir -p "$BUILDX_CONFIG" out flags

# flag 文件只在首次缺失时生成，方便自己改成别的内容重新练
[ -f flags/l1.flag ] || printf '%s\n' 'FLAG{jdbc_cc6_session_status_2026}' > flags/l1.flag
[ -f flags/l2.flag ] || printf '%s\n' 'FLAG{jdbc_cc6_collation_2026}'   > flags/l2.flag

docker compose -f compose.yml up -d --build

echo
echo "靶场地址："
echo "  L1  拦截器劫持   http://127.0.0.1:19300/   Connector/J 8.0.19"
echo "  L2  排序规则投毒 http://127.0.0.1:19301/   Connector/J 5.1.40"
echo "  L3  堵住入口     http://127.0.0.1:19302/   修复对照"
echo "  伪造 MySQL      127.0.0.1:19306"
echo
echo "验证：  python3 poc/exploit.py --all"
