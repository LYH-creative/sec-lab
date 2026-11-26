#!/bin/sh
# 边界机启动脚本：
# 1. 生成 sshd 主机密钥（容器每次重建都是新的）
# 2. 启动 sshd 作为 L2 隧道的服务端
# 3. 拉起 L4 的 HTTP CONNECT 代理和 L3 的反向 SOCKS 客户端
set -e

ssh-keygen -A >/dev/null 2>&1
mkdir -p /run/sshd
chmod 700 /root/.ssh
chmod 600 /root/.ssh/authorized_keys

echo "[pivot] sshd starting on :22"
/usr/sbin/sshd -D -e &

echo "[pivot] L4 http proxy on :8080"
python3 -u /opt/http_proxy.py &

echo "[pivot] L3 reverse socks agent -> attacker:9001"
python3 -u /opt/rev_agent.py &

echo "[pivot] L5 ICMP tunnel server (raw socket)"
python3 -u /opt/icmp_server.py &

echo "[pivot] L7 DNS tunnel server (UDP 5300)"
python3 -u /opt/dns_server.py &

# L6/L7/L8 由练习者手动搭建，不在启动时拉起：
#   L6 chisel   —— 需要在 attacker 起 server、pivot 起 client
#   L7 iodine   —— 需要在 pivot 起 iodined、attacker 起 iodine 客户端
#   L8 proxychains —— 复用 L2/L3 的 SOCKS，配置 proxychains 即可

# 保持容器前台存活
wait
