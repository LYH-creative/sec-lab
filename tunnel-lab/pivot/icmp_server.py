#!/usr/bin/env python3
"""L5 ICMP 隧道 —— 边界机侧服务端（Python 标准库实现）。

为什么用 ICMP
- 网络层关卡。很多环境禁 TCP/UDP，但允许 ping（ICMP echo）。
- 把数据塞进 ICMP echo 的 payload，就能借 ping 通道传任意字节。
- 本实现不需要 tun 设备、不需要 NET_ADMIN，只需要 NET_RAW（cap_add）。

协议（极简，凑合教学用）
- 客户端发一个 ICMP echo request，payload 格式：
      GET <host> <port> <path>\n
- 服务端收到后，用 TCP 连 host:port，发一个原始 HTTP GET，
  把响应正文分块塞进 ICMP echo reply 的 payload 返回。
- 分块：每块前面加序号 "seq/total:"，客户端重组。

为什么能收到 echo request
- raw socket 用 IPPROTO_ICMP 能抓到发给本机的所有 ICMP 包，
  包括 ping。这里顺手把这些包当"数据报"用。
"""

import socket
import struct
import threading

ICMP_ECHO = 8
ICMP_REPLY = 0
CHUNK = 900          # 每个 ICMP 包 payload 上限，留余量给 IP 头


def checksum(data):
    """ICMP 校验和：16 位反码求和。"""
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return (~total) & 0xFFFF


def build_icmp(icmp_type, ident, seq, payload):
    """构造一个 ICMP 包：type/code/checksum/id/seq + payload。"""
    header = struct.pack("!BBHHH", icmp_type, 0, 0, ident, seq)
    csum = checksum(header + payload)
    return struct.pack("!BBHHH", icmp_type, 0, csum, ident, seq) + payload


def send_reply(sock, dest, ident, seq, payload):
    """回一个 ICMP echo reply，携带指定 payload。"""
    sock.sendto(build_icmp(ICMP_REPLY, ident, seq, payload), (dest, 0))


def fetch(host, port, path):
    """从内网服务取响应正文。"""
    s = socket.create_connection((host, port), timeout=5)
    req = (
        f"GET {path} HTTP/1.0\r\n"
        f"Host: {host}:{port}\r\n"
        "Connection: close\r\n\r\n"
    ).encode()
    s.sendall(req)
    chunks = []
    while True:
        data = s.recv(65536)
        if not data:
            break
        chunks.append(data)
    s.close()
    raw = b"".join(chunks)
    _, _, body = raw.partition(b"\r\n\r\n")
    return body


def handle_request(sock, src, ident, seq, payload):
    """解析 GET 请求，取回内容，分块用 ICMP reply 送回。"""
    text = payload.decode(errors="replace").strip()
    parts = text.split()
    if len(parts) != 4 or parts[0] != "GET":
        send_reply(sock, src, ident, seq, b"ERR bad request")
        return
    _, host, port, path = parts
    try:
        body = fetch(host, int(port), path)
    except Exception as exc:
        send_reply(sock, src, ident, seq, f"ERR {exc}".encode())
        return

    blocks = [body[i:i + CHUNK] for i in range(0, len(body), CHUNK)] or [b""]
    total = len(blocks)
    for i, block in enumerate(blocks):
        tagged = f"{i}/{total}:".encode() + block
        send_reply(sock, src, ident, seq + i, tagged)


def main():
    # IPPROTO_ICMP 的 raw socket 抓所有发给本机的 ICMP 包
    sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    print("[icmp-server] listening on raw ICMP socket", flush=True)
    while True:
        data, addr = sock.recvfrom(65535)
        if len(data) < 28:
            continue
        icmp_type = data[20]
        if icmp_type != ICMP_ECHO:
            continue
        ident, seq = struct.unpack("!HH", data[24:28])
        payload = data[28:]
        threading.Thread(
            target=handle_request,
            args=(sock, addr[0], ident, seq, payload),
            daemon=True,
        ).start()


if __name__ == "__main__":
    main()
