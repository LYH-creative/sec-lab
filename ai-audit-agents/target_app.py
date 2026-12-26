#!/usr/bin/env python3.12
# -*- coding: utf-8 -*-
"""
靶子服务：一个故意写好几种典型漏洞的极小 Web 应用。

设计目的
    Agent A 会直接读取本文件的源码做静态审计，所以这里的漏洞必须是
    "源码里一眼能定位到 sink"的写法，不能靠混淆。每个危险调用都放在
    一个独立的 handler 函数里，再通过 ROUTES 映射到 URL，方便 A 从
    "sink 所在函数"反推出"可访问的 URL 和参数名"。

为什么不用 Flask
    保持零第三方依赖。http.server + urllib.parse 足够跑通整条链路，
    换机器不会因为装不上包而失败。

端点一览
    /ping?host=...    命令注入（os.popen 拼接）
    /read?file=...    任意文件读取（open 直接用用户输入）
    /user?id=...      SQL 注入（sqlite3 execute 字符串拼接）
    /calc?x=...       安全端点（int() 严格校验，用来做误报对照）

启动方式
    python3.12 target_app.py            # 监听 127.0.0.1:8765
    TARGET_PORT=9000 python3.12 target_app.py
"""
import json
import os
import sqlite3
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

PORT = int(os.environ.get("TARGET_PORT", "8765"))


# 建一个内存数据库，里面放三行数据。
# 正常请求 /user?id=1 只返回一行；注入 "1 OR 1=1" 会返回三行，
# 这就是 Agent C 判定注入成功的客观特征。
def build_db():
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute("CREATE TABLE users (id INTEGER, name TEXT)")
    conn.executemany(
        "INSERT INTO users VALUES (?, ?)",
        [(1, "alice"), (2, "bob"), (3, "carol")],
    )
    conn.commit()
    return conn


DB = build_db()


# 下面三个 handler 各含一个真实 sink。
# 注意参数都是 params.get(...)[0] 直接取，没有任何校验 —— 这是刻意的。
def ping_handler(params):
    host = params.get("host", ["127.0.0.1"])[0]
    output = os.popen("echo " + host).read()
    return {"ok": True, "data": output.strip()}


def read_handler(params):
    path = params.get("file", ["/etc/hostname"])[0]
    with open(path, "r", errors="replace") as f:
        content = f.read()
    return {"ok": True, "data": content[:2000]}


def user_handler(params):
    uid = params.get("id", ["1"])[0]
    sql = "SELECT id,name FROM users WHERE id = " + uid
    rows = DB.execute(sql).fetchall()
    return {"ok": True, "data": rows, "count": len(rows)}


# 安全对照端点：int() 会把非数字输入直接打掉，不存在注入面。
def calc_handler(params):
    x = int(params.get("x", ["0"])[0])
    return {"ok": True, "data": x * x}


# URL -> 函数名。Agent A 靠这张表把"审计到的函数"变成"能打的 URL"。
ROUTES = {
    "/ping": "ping_handler",
    "/read": "read_handler",
    "/user": "user_handler",
    "/calc": "calc_handler",
}

HANDLERS = {
    "ping_handler": ping_handler,
    "read_handler": read_handler,
    "user_handler": user_handler,
    "calc_handler": calc_handler,
}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)
        route = ROUTES.get(parsed.path)

        if route is None:
            self._reply(404, {"ok": False, "error": "not found"})
            return

        try:
            result = HANDLERS[route](params)
            self._reply(200, result)
        except Exception as exc:
            # 把异常类型回给客户端：Agent C 可以用它确认 SQL 语法被打破。
            self._reply(200, {"ok": False, "error": type(exc).__name__, "msg": str(exc)})

    def _reply(self, status, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        # 静音默认访问日志，让终端只输出 agent 的信息。
        pass


if __name__ == "__main__":
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    print(f"[target] listening on http://127.0.0.1:{PORT}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        sys.exit(0)
