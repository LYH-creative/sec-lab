FROM python:3.12-alpine

# 员工机需要两样东西：
#   1. iptables —— 配出网白名单（模拟企业终端管控）
#   2. python3  —— 跑钓鱼马子 beacon.py（标准库 DNS 客户端）
# alpine 的 apk 装 iptables 很快（实测 17MB / 几秒）。
RUN apk add --no-cache iptables

WORKDIR /opt/employee
COPY beacon.py /opt/employee/beacon.py
COPY entrypoint.sh /opt/employee/entrypoint.sh
COPY firewall.sh /opt/employee/firewall.sh
RUN chmod +x /opt/employee/entrypoint.sh /opt/employee/firewall.sh

# 员工机本地的两个"敏感文件"：L3 外带 note，L4 外带 secret（等价飞书本地缓存）。
# flag 本体在 c2 的 /flags 只读挂载，员工机看不到。
RUN echo "EMPLOYEE_HOSTNAME=employee" > /opt/employee/note.txt && \
    echo "Q112DNS-TUNNEL-SECRET-CACHE" > /opt/employee/secret.txt

ENTRYPOINT ["/opt/employee/entrypoint.sh"]
