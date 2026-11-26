#!/usr/bin/env python3
"""内网机的 flag 服务（Python 标准库实现）。

设计说明
- 只监听 0.0.0.0:8000，且只在 back-net 网络上可见。
- 攻击机 attacker 不在 back-net，所以直连 internal:8000 必定失败。
- 四个关卡各有独立路径，必须打通对应隧道才能读到。
- 响应头带 X-Served-By: internal，用来在验证时确认流量确实到了内网机。
"""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

FLAGS = Path("/flags")

INDEX = """<!doctype html><meta charset="utf-8">
<title>internal · tunnel-lab</title>
<h1>你已经到达内网机</h1>
<p>能看见这个页面，说明隧道打通了。</p>
<ul>
<li><a href="/flag/l1">/flag/l1</a></li>
<li><a href="/flag/l2">/flag/l2</a></li>
<li><a href="/flag/l3">/flag/l3</a></li>
<li><a href="/flag/l4">/flag/l4</a></li>
<li><a href="/flag/l5">/flag/l5</a></li>
<li><a href="/flag/l6">/flag/l6</a></li>
<li><a href="/flag/l7">/flag/l7</a></li>
<li><a href="/flag/l8">/flag/l8</a></li>
</ul>
"""


class Handler(BaseHTTPRequestHandler):
    """只实现 GET，路由到索引或某个 flag 文件。"""

    def do_GET(self):
        if self.path == "/":
            body = INDEX.encode()
            ctype = "text/html; charset=utf-8"
        elif self.path == "/health":
            body = b"ok\n"
            ctype = "text/plain"
        elif self.path.startswith("/flag/l") and self.path[7:8].isdigit():
            level = self.path[7]
            f = FLAGS / f"l{level}.flag"
            if not f.exists():
                self.send_error(404, "flag not found")
                return
            body = f.read_bytes()
            ctype = "text/plain; charset=utf-8"
        else:
            self.send_error(404, "not found")
            return

        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Served-By", "internal")
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    print("[internal] flag service on 0.0.0.0:8000", flush=True)
    ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
