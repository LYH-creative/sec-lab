FROM alpine:3.20

# - openssh/socat/python3：L1/L2/L3/L4
# - iodine：L7 DNS 隧道服务端（iodined）
# - iproute2：iodined 建立 tun 接口需要
RUN apk add --no-cache \
      openssh python3 socat iodine iproute2

RUN mkdir -p /root/.ssh && chmod 700 /root/.ssh
COPY authorized_keys /root/.ssh/authorized_keys
RUN chmod 600 /root/.ssh/authorized_keys

# 允许 root 用公钥登录，禁止密码登录，并打开 sshd 的端口转发能力
RUN printf '%s\n' \
      'PermitRootLogin prohibit-password' \
      'PasswordAuthentication no' \
      'PubkeyAuthentication yes' \
      'AllowTcpForwarding yes' \
      'GatewayPorts yes' \
      > /etc/ssh/sshd_config

COPY bin/chisel /usr/local/bin/chisel
COPY bin/frpc /usr/local/bin/frpc
COPY bin/frps /usr/local/bin/frps

COPY http_proxy.py /opt/http_proxy.py
COPY rev_agent.py /opt/rev_agent.py
COPY icmp_server.py /opt/icmp_server.py
COPY dns_server.py /opt/dns_server.py
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 22 8080

ENTRYPOINT ["/entrypoint.sh"]
