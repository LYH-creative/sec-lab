#!/usr/bin/env python3
"""内网服务：模拟「只有内网能访问」的管理后台。

这个服务在容器网络里只有 19501 端口，不映射到宿主。
L4 的关键设计：它要求 Host 头必须是 rebind.lab —— 这正是浏览器
同源策略场景里攻击者需要的条件：浏览器认为自己在访问 rebind.lab，
于是把响应交给攻击者 JS；换成 /fetch_safe 用 IP 直连，Host 头变了，
L4 就拿不到。这样 L4 和 L5 的差别是真实的，不是人为塞 flag。
"""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = 19501


def read_flag(name: str) -> str:
    try:
        with open(f"/flags/{name}.flag", encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return "(flag file missing)"


class Handler(BaseHTTPRequestHandler):
    def _send(self, status: int, obj):
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        host = (self.headers.get("Host") or "").split(":")[0]
        path = self.path.split("?", 1)[0]

        if path == "/":
            self._send(200, {
                "service": "internal admin",
                "your_host_header": host,
                "note": "L3 flag on /flag_l3 (any Host); L4 requires Host: rebind.lab",
            })
        elif path == "/flag_l3":
            self._send(200, {"flag": read_flag("l3"), "host": host})
        elif path == "/flag_l4":
            if host.lower() == "rebind.lab":
                self._send(200, {"flag": read_flag("l4"), "host": host})
            else:
                self._send(403, {
                    "error": "Host header mismatch",
                    "required": "rebind.lab",
                    "your_host": host,
                })
        else:
            self._send(404, {"error": "not found", "host": host})

    def log_message(self, fmt, *args):
        print("[internal] " + (fmt % args), flush=True)


def main():
    print(f"[internal] HTTP {PORT} ready", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
