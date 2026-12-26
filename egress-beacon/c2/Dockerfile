FROM python:3.12-alpine

# c2 只需 python，标准库够用；alpine 镜像小、启动快。
# 不装任何第三方包：dns_c2.py 自己解析 DNS 报文。
WORKDIR /opt/c2
COPY dns_c2.py /opt/c2/dns_c2.py

EXPOSE 53/udp 8080/tcp

CMD ["python3", "-u", "/opt/c2/dns_c2.py"]
