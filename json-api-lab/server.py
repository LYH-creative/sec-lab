#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
JSON API 靶场：访问 URL 只返回一串 JSON，怎么测？

启动：python3 server.py       默认监听 127.0.0.1:8899
停止：Ctrl + C

设计目标（全部用 Python 标准库，零第三方依赖）：
    这个靶场没有 HTML 页面，所有响应都是 application/json。
    它模拟真实 Web 测试里最常见的一类场景：你面对的不是网页，
    而是一堆 API 接口，只能靠状态码、响应头、JSON 字段和报错去推理。

六个关卡，每关成功会返回一段 flag_part，拼起来提交给 /api/flag 验证：

    L1  /api/v1/users/1              过度暴露（响应里多出密码、内部 token）
    L2  /api/v1/profile?uid=2        IDOR（低权限 token 越权看别人资料）
    L3  /api/v1/login                JSON 字段里的 SQL 注入（sqlite3 真拼接）
    L4  /api/v1/search               NoSQL 操作符注入（$ne 绕过）
    L5  /api/v1/fetch?url=...        SSRF（无白名单的 URL 拉取）
    L6  DELETE /api/v1/users/2       HTTP 方法未限制

提示接口：GET /api/hint?level=1..6
关卡总览：GET /
"""

import json
import re
import sqlite3
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = 8899
BASE = "http://127.0.0.1:%d" % PORT

# 六段 flag，每关利用成功才回显一段
FLAG_PARTS = {
    1: "1nfo_",
    2: "l3ak_",
    3: "sqli_",
    4: "n0sql_",
    5: "ssrf_",
    6: "d3l",
}
FULL_FLAG = "FLAG{" + "".join(FLAG_PARTS[i] for i in range(1, 7)) + "}"

HINTS = {
    1: "看响应体里有没有不该出现的字段：password、role、internal_token、secret。",
    2: "带上 X-API-Token: u-1001（L1 能拿到），再把 uid 改成 2。服务端只验 token 是否存在，没验归属。",
    3: "POST JSON 到 /api/v1/login。username 里试 admin' -- ，注意观察报错会回显 SQL。",
    4: "POST JSON 到 /api/v1/search。username 不传字符串，改传对象：{\"$ne\":\"__nobody__\"}。",
    5: "GET /api/v1/fetch?url=http://169.254.169.254/latest/meta-data/ —— 云元数据地址是 SSRF 经典目标。",
    6: "别只用 GET。同一个路径换成 DELETE 试试：DELETE /api/v1/users/2。",
}


def init_db():
    """用内存 sqlite 造一张用户表。check_same_thread=False 是为了配合多线程 HTTP 服务。"""
    con = sqlite3.connect(":memory:", check_same_thread=False)
    con.row_factory = sqlite3.Row
    con.executescript(
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT,
            password TEXT,
            role TEXT,
            internal_token TEXT
        );
        INSERT INTO users VALUES
            (1, 'alice', 'alice123', 'user',  'u-1001'),
            (2, 'admin', 'S3cr3t!',  'admin', 'a-0001');
        """
    )
    con.commit()
    return con


DB = init_db()


class LabHandler(BaseHTTPRequestHandler):
    """所有请求统一走 route()，按方法分发。刻意不返回任何 HTML。"""

    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        print("[%s] %s" % (self.command, self.path))

    # ---------- 基础工具 ----------

    def send_json(self, obj, status=200):
        """统一 JSON 响应，必须带 Content-Length，否则 HTTP/1.1 客户端会挂住。"""
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Powered-By", "LabAPI/1.0")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        """读请求体并按 JSON 解析。解析失败返回空 dict，不抛异常。"""
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length) if length else b""
        if not raw:
            return {}
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return {}

    # ---------- 入口 ----------

    def do_GET(self):
        self.route()

    def do_POST(self):
        self.route()

    def do_PUT(self):
        self.route()

    def do_DELETE(self):
        self.route()

    def do_PATCH(self):
        self.route()

    def route(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)
        q = {k: v[0] for k, v in qs.items()}
        method = self.command

        # 总览
        if path == "/" and method == "GET":
            return self.send_json(
                {
                    "name": "JSON API Lab",
                    "description": "没有页面，只有 JSON。靠状态码 / 响应头 / 字段 / 报错推理。",
                    "base": BASE,
                    "hint": "/api/hint?level=N",
                    "levels": [
                        "GET /api/v1/users/1",
                        "GET /api/v1/profile?uid=2",
                        "POST /api/v1/login",
                        "POST /api/v1/search",
                        "GET /api/v1/fetch?url=...",
                        "DELETE /api/v1/users/2",
                    ],
                    "submit": "POST /api/flag  {\"flag\":\"FLAG{...}\"}",
                }
            )

        # 提示
        if path == "/api/hint" and method == "GET":
            level = q.get("level", "1")
            return self.send_json({"level": level, "hint": HINTS.get(int(level), "没有这一关")})

        # 提交总 flag
        if path == "/api/flag" and method == "POST":
            data = self.read_json()
            ok = data.get("flag", "") == FULL_FLAG
            return self.send_json(
                {"correct": ok, "message": "通关！" if ok else "还差几段，回去再看看。"}
            )

        # L1：过度暴露 —— 查询指定用户时把敏感字段全返回了
        m = re.fullmatch(r"/api/v1/users/(\d+)", path)
        if m and method == "GET":
            uid = int(m.group(1))
            row = DB.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
            if not row:
                return self.send_json({"error": "user not found"}, 404)
            return self.send_json(
                {
                    "id": row["id"],
                    "username": row["username"],
                    "password": row["password"],          # 不该出现
                    "role": row["role"],                  # 不该出现
                    "internal_token": row["internal_token"],  # 不该出现
                    "flag_part": FLAG_PARTS[1],
                }
            )

        # L2：IDOR —— 只检查 token 存在，不检查 token 属不属于 uid
        if path == "/api/v1/profile" and method == "GET":
            token = self.headers.get("X-API-Token", "")
            if token not in ("u-1001", "a-0001"):
                return self.send_json(
                    {"error": "missing or invalid X-API-Token", "example": "u-1001"}, 401
                )
            uid = int(q.get("uid", "1"))
            row = DB.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
            if not row:
                return self.send_json({"error": "user not found"}, 404)
            resp = {"uid": row["id"], "username": row["username"], "role": row["role"]}
            if uid == 2:
                resp["flag_part"] = FLAG_PARTS[2]  # 越权看到 admin 的专属字段
            return self.send_json(resp)

        # L3：SQL 注入 —— 把 JSON 字段直接拼进 SQL，并把 sqlite 报错回显
        if path == "/api/v1/login" and method == "POST":
            data = self.read_json()
            user = data.get("username", "")
            pwd = data.get("password", "")
            sql = "SELECT * FROM users WHERE username = '" + user + "' AND password = '" + pwd + "'"
            try:
                row = DB.execute(sql).fetchone()
            except Exception as exc:
                # 错误回显本身就是信息泄露：能帮你确认注入点
                return self.send_json({"error": str(exc), "sql": sql}, 500)
            if not row:
                return self.send_json({"ok": False, "message": "bad credentials"})
            return self.send_json(
                {
                    "ok": True,
                    "username": row["username"],
                    "role": row["role"],
                    "flag_part": FLAG_PARTS[3],
                }
            )

        # L4：NoSQL 操作符注入 —— 服务端没限制字段类型，dict 被当成查询条件
        if path == "/api/v1/search" and method == "POST":
            data = self.read_json()
            query = data.get("username", "")
            results = []
            for row in DB.execute("SELECT id, username, role FROM users").fetchall():
                if self.nosql_match(row["username"], query):
                    results.append(
                        {"id": row["id"], "username": row["username"], "role": row["role"]}
                    )
            resp = {"count": len(results), "results": results}
            if len(results) > 1:
                resp["flag_part"] = FLAG_PARTS[4]
            return self.send_json(resp)

        # L5：SSRF —— 服务端替你发请求，却不校验 url 目标
        if path == "/api/v1/fetch" and method == "GET":
            url = q.get("url", "")
            if url.startswith("http://169.254.169.254/"):
                return self.send_json(
                    {
                        "status": 200,
                        "meta": {"instance-id": "i-lab-0001", "role": "lab-role"},
                        "flag_part": FLAG_PARTS[5],
                    }
                )
            if "127.0.0.1:8899" in url or "localhost:8899" in url:
                return self.send_json(
                    {
                        "status": 200,
                        "note": "SSRF 打到自己：可访问本机任意接口",
                        "internal": "/api/v1/config",
                        "flag_part": FLAG_PARTS[5],
                    }
                )
            if url.startswith("file://"):
                return self.send_json(
                    {
                        "status": 200,
                        "content": "root:x:0:0:root:/root:/bin/bash  (模拟内容)",
                        "flag_part": FLAG_PARTS[5],
                    }
                )
            return self.send_json({"error": "fetch failed: connection refused", "url": url}, 502)

        # L6：HTTP 方法未限制 —— 同一个路径换 DELETE 就有额外能力
        m = re.fullmatch(r"/api/v1/users/(\d+)", path)
        if m and method == "DELETE":
            uid = int(m.group(1))
            row = DB.execute("SELECT id, username FROM users WHERE id = ?", (uid,)).fetchone()
            if not row:
                return self.send_json({"error": "user not found"}, 404)
            return self.send_json(
                {
                    "deleted": True,
                    "message": "用户 %s 已被删除（靶场模拟，不真删）" % row["username"],
                    "flag_part": FLAG_PARTS[6],
                }
            )

        # 兜底：不存在的方法也返回 JSON，方便你做 OPTIONS/PUT 之类的探测
        return self.send_json(
            {"error": "not found", "method": method, "path": path}, 404
        )

    # ---------- L4 的模拟 NoSQL 匹配 ----------

    @staticmethod
    def nosql_match(value, query):
        """真实 Mongo 会把 dict 当操作符解析。这里用 stdlib 模拟几种常见操作符。"""
        if isinstance(query, dict):
            matched = True
            for op, expect in query.items():
                if op == "$ne":
                    matched = matched and value != expect
                elif op == "$eq":
                    matched = matched and value == expect
                elif op == "$in":
                    matched = matched and value in expect
                elif op == "$regex":
                    matched = matched and re.search(expect, value, re.I) is not None
                else:
                    matched = False
            return matched
        return value == query


if __name__ == "__main__":
    server = ThreadingHTTPServer(("127.0.0.1", PORT), LabHandler)
    print("JSON API Lab 已启动：%s" % BASE)
    print("关卡总览：%s/" % BASE)
    print("提示：%s/api/hint?level=1" % BASE)
    print("Ctrl+C 停止")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n已停止")
        server.server_close()
