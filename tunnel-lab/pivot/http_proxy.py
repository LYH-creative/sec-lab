#!/usr/bin/env python3
"""L4 HTTP 隧道 —— 边界机上的正向代理（Python 标准库实现）。

说明
- 只监听 8080，模拟"边界机只对外开一个 Web 端口"的场景。
- 支持标准 HTTP CONNECT 方法：curl -x http://pivot:8080 会把请求发到这里。
- 这里故意只放行 internal:8000，模拟 ACL；访问别的地址返回 403。
- 真正流量在 CONNECT 建立后是裸 TCP 转发，代理只看得到目标地址，
  看不到内部 HTTP 内容，这就是 HTTP 隧道比普通反向代理隐蔽的地方。
"""

import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ALLOW = {("internal", 8000), ("127.0.0.1", 8000)}


def parse_authority(path):
    """把 CONNECT 后面的 host:port 拆开。"""
    if ":" in path:
        host, _, port = path.rpartition(":")
        return host, int(port)
    return path, 80


def pipe(a, b):
    def copy(src, dst):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    t = threading.Thread(target=copy, args=(a, b), daemon=True)
    t.start()
    copy(b, a)
    t.join(timeout=2)
    a.close()
    b.close()


class Proxy(BaseHTTPRequestHandler):
    """只实现 CONNECT；其余方法返回 405。"""

    protocol_version = "HTTP/1.1"

    def do_CONNECT(self):
        host, port = parse_authority(self.path)
        if (host, port) not in ALLOW:
            self.send_error(403, f"blocked by ACL: {host}:{port}")
            return
        try:
            upstream = socket.create_connection((host, port), timeout=5)
        except OSError as exc:
            self.send_error(502, str(exc))
            return

        self.send_response(200, "Connection Established")
        self.end_headers()
        self.wfile.flush()
        print(f"[proxy] CONNECT {host}:{port} -> 200", flush=True)
        pipe(self.connection, upstream)
        self.close_connection = True

    def do_GET(self):
        """普通 HTTP 正向代理：curl -x 访问 http:// 目标时发的是绝对 URI 的
        GET（只有 https:// 才会用 CONNECT），所以这里必须支持，否则 L4 会 405。
        做法：解析绝对 URL -> 连目标 -> 发相对路径请求 -> 把上游原始响应
        字节直接写回客户端连接（不套自己的响应头，避免嵌套）。
        """
        from urllib.parse import urlsplit

        u = urlsplit(self.path)
        if not u.scheme or not u.hostname:
            self.send_error(400, "absolute URI required")
            return
        host, port = u.hostname, u.port or 80
        if (host, port) not in ALLOW:
            self.send_error(403, f"blocked by ACL: {host}:{port}")
            return
        try:
            upstream = socket.create_connection((host, port), timeout=5)
        except OSError as exc:
            self.send_error(502, str(exc))
            return

        path = u.path or "/"
        if u.query:
            path += "?" + u.query
        req = (
            f"GET {path} HTTP/1.0\r\n"
            f"Host: {host}:{port}\r\n"
            "Connection: close\r\n\r\n"
        )
        upstream.sendall(req.encode())

        chunks = []
        while True:
            data = upstream.recv(65536)
            if not data:
                break
            chunks.append(data)
        upstream.close()

        self.connection.sendall(b"".join(chunks))
        self.close_connection = True
        print(f"[proxy] GET {host}:{port}{path} -> relayed", flush=True)

    def log_message(self, fmt, *args):
        pass


if __name__ == "__main__":
    print("[proxy] HTTP CONNECT proxy on 0.0.0.0:8080", flush=True)
    ThreadingHTTPServer(("0.0.0.0", 8080), Proxy).serve_forever()
