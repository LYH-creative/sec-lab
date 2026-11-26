#!/usr/bin/env python3
"""L5 ICMP 隧道 —— 攻击机侧客户端（Python 标准库实现）。

它做两件事：
- 本地起一个 HTTP 代理（默认 18083），curl -x 把 HTTP 请求发进来。
  端口避开 L2 ssh -L 用的 18080，否则两个代理抢占同一端口。
- 把请求编码成 ICMP echo request 发给 pivot，再把 echo reply 里的
  分块响应重组，当作 HTTP 响应还给 curl。

为什么要本地代理：curl 只会说 HTTP，不会说 ICMP。这个客户端就是
"HTTP <-> ICMP" 的翻译器。这也是所有隧道工具的共同套路——
在本地开一个标准接口，把流量翻译成隧道协议送出去。
"""

import queue
import socket
import struct
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PIVOT = "pivot"
LOCAL_PORT = 18083
ICMP_ECHO = 8
ICMP_REPLY = 0

pending = {}          # (ident, seq) -> Queue，等待对应 reply
lock = threading.Lock()


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return (~total) & 0xFFFF


def build_icmp(icmp_type, ident, seq, payload):
    header = struct.pack("!BBHHH", icmp_type, 0, 0, ident, seq)
    csum = checksum(header + payload)
    return struct.pack("!BBHHH", icmp_type, 0, csum, ident, seq) + payload


def reply_reader(sock):
    """后台线程：收所有 ICMP reply，按 (ident, seq) 分发给等待中的请求。"""
    while True:
        data, _ = sock.recvfrom(65535)
        if len(data) < 28 or data[20] != ICMP_REPLY:
            continue
        ident, seq = struct.unpack("!HH", data[24:28])
        payload = data[28:]
        with lock:
            q = pending.get((ident, seq))
        if q:
            q.put(payload)


def icmp_get(host, port, path):
    """把一个 GET 请求封装进 ICMP，等到全部响应块回来再返回正文。"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    ident = threading.get_ident() & 0xFFFF
    q = queue.Queue()
    with lock:
        pending[(ident, 0)] = q

    payload = f"GET {host} {port} {path}".encode()
    packet = build_icmp(ICMP_ECHO, ident, 0, payload)
    sock.sendto(packet, (PIVOT, 0))

    blocks = {}
    total = None
    deadline_blocks = 40          # 最多收 40 块，避免死等
    for _ in range(deadline_blocks):
        try:
            chunk = q.get(timeout=3)
        except queue.Empty:
            break
        if chunk.startswith(b"ERR "):
            with lock:
                pending.pop((ident, 0), None)
            sock.close()
            raise RuntimeError(chunk.decode())
        head, _, body = chunk.partition(b":")
        try:
            idx, tot = head.decode().split("/")
            idx, tot = int(idx), int(tot)
        except ValueError:
            continue
        total = tot
        blocks[idx] = body
        if len(blocks) == total:
            break

    with lock:
        pending.pop((ident, 0), None)
    sock.close()
    if total is None:
        raise RuntimeError("no reply from ICMP tunnel")
    return b"".join(blocks[i] for i in range(total))


class Proxy(BaseHTTPRequestHandler):
    """本地 HTTP 代理：把绝对 URI 的 GET 转成 ICMP 请求。"""

    protocol_version = "HTTP/1.1"

    def do_GET(self):
        from urllib.parse import urlsplit
        u = urlsplit(self.path)
        if not u.hostname:
            self.send_error(400, "absolute URI required")
            return
        try:
            body = icmp_get(u.hostname, u.port or 80, u.path or "/")
        except Exception as exc:
            self.send_error(502, str(exc))
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass


def main():
    # 一个常驻 raw socket 负责收所有 ICMP reply
    listener = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    threading.Thread(target=reply_reader, args=(listener,), daemon=True).start()
    print(f"[icmp-client] local proxy on :{LOCAL_PORT}, tunnel via ICMP -> {PIVOT}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", LOCAL_PORT), Proxy).serve_forever()


if __name__ == "__main__":
    main()
