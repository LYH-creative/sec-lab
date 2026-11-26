#!/bin/sh
# 隧道靶场八关自检（在宿主机跑：./scripts/check.sh）
#
# 覆盖分层：传输层(L1/L6) · 应用层(L2/L3/L4/L7/L8) · 网络层(L5)
# 每关都验证打通隧道后能拿到对应 flag，前置先确认直连不通。
#
# 大多数关卡服务随容器启动；L6 chisel 需要双边手动起，脚本里自动完成。
#
# 踩坑记录：清理旧进程不要用 pkill -f "socat ..."，
# 那会匹配到执行它的 sh -c 自身命令行，把自己杀掉。这里改用 pkill -x 精确按进程名杀。

set -u
cd "$(dirname "$0")/.."

A="docker exec tunnel-attacker"
P="docker exec tunnel-pivot"
GREEN='\033[32m'; RED='\033[31m'; RESET='\033[0m'

ok()   { printf "${GREEN}[PASS]${RESET} %s\n" "$1"; }
fail() { printf "${RED}[FAIL]${RESET} %s\n" "$1"; }

echo "=== 0. 前置：直连必须不通 ==="
if $A sh -c 'wget -q -O - --timeout=2 http://internal:8000/health' 2>/dev/null | grep -q ok; then
    fail "attacker 竟然能直连 internal —— 网络隔离失效，检查 compose 网络"
    exit 1
else
    ok "attacker 无法直连 internal（符合预期）"
fi

echo
echo "=== L1 socat 端口转发 ==="
$P sh -c 'pkill -x socat 2>/dev/null || true'
$P sh -c 'socat TCP-LISTEN:8888,fork TCP:internal:8000 >/dev/null 2>&1 &'
sleep 1
L1=$($A sh -c 'wget -q -O - http://pivot:8888/flag/l1' 2>/dev/null)
echo "  flag: $L1"
echo "$L1" | grep -q 'FLAG{' && ok "L1 拿到 flag" || fail "L1 未拿到 flag"

echo
echo "=== L2 SSH 本地转发 ==="
$A sh -c 'pkill -x ssh 2>/dev/null || true'
$A sh -c 'ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -i /root/.ssh/id_ed25519 -N -L 18080:internal:8000 root@pivot >/dev/null 2>&1 &'
sleep 2
L2=$($A sh -c 'wget -q -O - http://127.0.0.1:18080/flag/l2' 2>/dev/null)
echo "  flag: $L2"
echo "$L2" | grep -q 'FLAG{' && ok "L2 拿到 flag" || fail "L2 未拿到 flag"

echo
echo "=== L2b SSH 动态转发（SOCKS） ==="
$A sh -c 'pkill -x ssh 2>/dev/null || true'
$A sh -c 'ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -i /root/.ssh/id_ed25519 -N -D 1081 root@pivot >/dev/null 2>&1 &'
sleep 2
L2B=$($A sh -c 'curl -s --socks5-hostname 127.0.0.1:1081 http://internal:8000/flag/l2' 2>/dev/null)
echo "  flag: $L2B"
echo "$L2B" | grep -q 'FLAG{' && ok "L2b 动态转发拿到 flag" || fail "L2b 未拿到 flag"

echo
echo "=== L3 反向 SOCKS ==="
# 控制端在 attacker 上随容器启动；agent 在 pivot 上随容器启动
L3=$($A sh -c 'curl -s --socks5-hostname 127.0.0.1:1080 http://internal:8000/flag/l3' 2>/dev/null)
echo "  flag: $L3"
echo "$L3" | grep -q 'FLAG{' && ok "L3 拿到 flag" || fail "L3 未拿到 flag（检查 pivot 的 rev_agent 日志）"

echo
echo "=== L4 HTTP 代理隧道 ==="
# 重启代理加载新代码
$P sh -c 'pkill -f http_proxy.py 2>/dev/null || true'
$P sh -c 'python3 -u /opt/http_proxy.py >/dev/null 2>&1 &'
sleep 1
L4=$($A sh -c 'curl -s -x http://pivot:8080 http://internal:8000/flag/l4' 2>/dev/null)
echo "  flag: $L4"
echo "$L4" | grep -q 'FLAG{' && ok "L4 拿到 flag" || fail "L4 未拿到 flag"

echo
echo "=== L5 ICMP 隧道（网络层）==="
# 随容器启动：attacker:18083 本地代理 <-> ICMP <-> pivot
L5=$($A sh -c 'curl -s --max-time 15 -x http://127.0.0.1:18083 http://internal:8000/flag/l5' 2>/dev/null)
echo "  flag: $L5"
echo "$L5" | grep -q 'FLAG{' && ok "L5 拿到 flag" || fail "L5 未拿到 flag（检查两端 raw socket 能力）"

echo
echo "=== L6 chisel 反向隧道（真实二进制）==="
$A sh -c 'pkill -x chisel 2>/dev/null || true'
$P sh -c 'pkill -x chisel 2>/dev/null || true'
$A sh -c 'chisel server --port 8979 --reverse --socks5 --auth user:pass >/dev/null 2>&1 &'
sleep 1
$P sh -c 'chisel client --auth user:pass attacker:8979 R:1082:socks >/dev/null 2>&1 &'
sleep 2
L6=$($A sh -c 'curl -s --socks5-hostname 127.0.0.1:1082 http://internal:8000/flag/l6' 2>/dev/null)
echo "  flag: $L6"
echo "$L6" | grep -q 'FLAG{' && ok "L6 拿到 flag" || fail "L6 未拿到 flag"
$A sh -c 'pkill -x chisel 2>/dev/null || true'
$P sh -c 'pkill -x chisel 2>/dev/null || true'

echo
echo "=== L7 DNS 隧道（应用层，仅 UDP）==="
# 随容器启动：attacker:18081 本地代理 <-> DNS TXT 查询 <-> pivot:5300
L7=$($A sh -c 'curl -s --max-time 15 -x http://127.0.0.1:18081 http://internal:8000/flag/l7' 2>/dev/null)
echo "  flag: $L7"
echo "$L7" | grep -q 'FLAG{' && ok "L7 拿到 flag" || fail "L7 未拿到 flag（检查 pivot 的 dns_server 日志）"

echo
echo "=== L8 proxychains 链式代理（工具链）==="
$A sh -c 'mkdir -p /etc/proxychains; cp /opt/proxychains.conf /etc/proxychains/proxychains.conf'
# 注意：不能从 pivot 的 eth0 取地址——那是 pivot 自己，不是 internal
INT_IP=$(docker exec tunnel-internal sh -c 'ip -4 addr show eth0 | grep -o "10.88.2.[0-9]*" | head -1')
L8=$($A sh -c "proxychains4 -q curl -s http://$INT_IP:8000/flag/l8" 2>/dev/null)
echo "  flag: $L8"
echo "$L8" | grep -q 'FLAG{' && ok "L8 拿到 flag" || fail "L8 未拿到 flag"

echo
echo "=== 完成 ==="
