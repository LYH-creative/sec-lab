FROM alpine:3.20

# 标准工具 + 隧道软件：
# - openssh-client/socat/curl：L1/L2/L4
# - python3：L3/L5 的 stdlib 隧道脚本
# - proxychains-ng：L8 链式代理
# - iodine：L7 DNS 隧道客户端
RUN apk add --no-cache \
      openssh-client socat curl python3 \
      proxychains-ng iodine

RUN mkdir -p /root/.ssh && chmod 700 /root/.ssh
COPY id_ed25519 /root/.ssh/id_ed25519
RUN chmod 600 /root/.ssh/id_ed25519

# 真实二进制工具（chisel / frp），随镜像带入
COPY bin/chisel /usr/local/bin/chisel
COPY bin/frpc /usr/local/bin/frpc

COPY rev_server.py /opt/rev_server.py
COPY icmp_client.py /opt/icmp_client.py
COPY dns_client.py /opt/dns_client.py
COPY proxychains.conf /opt/proxychains.conf

CMD ["sh", "-c", "python3 -u /opt/rev_server.py & python3 -u /opt/icmp_client.py & python3 -u /opt/dns_client.py & tail -f /dev/null"]
