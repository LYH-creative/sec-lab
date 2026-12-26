#!/bin/sh
# 员工机出网白名单（模拟企业终端管控策略）。
#
# 策略核心：默认拒绝一切出站，只放行到 C2 的 UDP 53（DNS）。
# 这就是题目里"目标域内设置出网白名单"的具象化——员工机被锁死，
# 看起来只能查 DNS，但 DNS 本身是一条可以被滥用的数据通道。
#
# 为什么只放行 UDP 53 而不是 TCP 53：
#   真实企业白名单常只放 UDP 53 给解析用，TCP 53（AXFR/大响应）会拦。
#   这里照这个习惯来，也逼着马子走 UDP 单包往返，代码更简单。
#
# INPUT 保持宽松：靶场不需要模拟入站封锁，重点是出站白名单。
# 注意 FORWARD 无关（员工机不是网关），不动它。

set -e

C2_IP="${C2_IP:-10.88.3.53}"

# 先清空旧规则，保证重复 up 不会叠加。
iptables -F OUTPUT
iptables -F INPUT

# 默认出站全丢、入站放行。
iptables -P OUTPUT DROP
iptables -P INPUT ACCEPT

# 回环口永远放行（进程本地通信、DNS 客户端本机回环都要用）。
iptables -A OUTPUT -o lo -j ACCEPT

# 白名单：只放行到 C2 的 UDP 53。
# 这一行就是整个靶场的"牢笼"——所有 TCP 出网（HTTP/SSH/反弹 shell）都出不去了。
iptables -A OUTPUT -p udp -d "$C2_IP" --dport 53 -j ACCEPT

# 让已建立/相关的连接回包能回来（DNS 响应靠 conntrack 匹配）。
iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

echo "[firewall] OUTPUT default DROP, allow UDP/53 -> $C2_IP only" >&2
iptables -S OUTPUT >&2
