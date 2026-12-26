#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
root-404 —— 根路径 404 的零线索黑盒靶场（纯 Python 标准库，无 Docker）

设计目标：打开 http://127.0.0.1:8767/ 只有 404，不给账号、不给路径。
所有入口都靠黑盒打法自己找：robots、备份、.git、目录爆破、403 绕过、
Host 虚拟主机、JS 硬编码、报错泄露、路径穿越、SQLi、SSRF、HTTP PUT。

每段 flag 藏在不同打法的终点，完整 flag 需在 /flag 校验。
所有线索文件在首次启动时自动生成，删除后可再次自动生成。
"""

from __future__ import annotations

import json
import re
import sqlite3
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HOST = "127.0.0.1"
PORT = 8767

BASE = Path(__file__).resolve().parent
WWW = BASE / "www"
SECRET = BASE / "secret"
STATIC = WWW / "static"
UPLOADS = WWW / "uploads"

# 八段 flag 依次对应八种打法；顺序即收集顺序
FRAGMENTS = {
    1: "r00t_",
    2: "404_",
    3: "but_",
    4: "n0t_",
    5: "bl1nd_",
    6: "1n_",
    7: "pl41n_",
    8: "s1ght",
}
EXPECTED = [FRAGMENTS[i] for i in range(1, 9)]
FLAG = "flag{" + "".join(EXPECTED) + "}"

VHOSTS = {"ghost.internal.lab", "internal.lab.local"}
LOOPBACK = {"127.0.0.1", "localhost", "2130706433", "0x7f000001"}


# ---------------------------------------------------------------------------
# 首次启动铺线索文件：只写不存在的文件，不覆盖你实验时改动过的内容
# ---------------------------------------------------------------------------
def seed() -> None:
    files = {
        "www/robots.txt": (
            "User-agent: *\n"
            "Disallow: /backup/\n"
            "Disallow: /.git/\n"
            "Disallow: /internal/\n"
            "Disallow: /console/\n"
            "Disallow: /admin/\n"
            "\n"
            "# build snapshot: /backup/app.py.bak\n"
            "# virtual host: ghost.internal.lab\n"
        ),
        "www/backup/app.py.bak": (
            "# ghost service build snapshot -- DO NOT DEPLOY\n"
            'ADMIN_TOKEN = "ghost-token-2026"\n'
            'DEPLOY_HOST = "ghost.internal.lab"\n'
            'FLAG_PART_1 = "r00t_"\n'
            "# staging directory: ../secret/ (one level above www/)\n"
            "# file reader: /files?name=... resolves from /static/\n"
        ),
        "www/.git/HEAD": "ref: refs/heads/main\n",
        "www/.git/config": (
            "[core]\n"
            "    repositoryformatversion = 0\n"
            '[remote "origin"]\n'
            "    url = https://internal.lab.local/ghost-service.git\n"
            "    fetch = +refs/heads/*:refs/remotes/origin/*\n"
            '[branch "main"]\n'
            "    description = FLAG_PART_2 = 404_\n"
        ),
        "www/static/app.js": (
            "/* ghost console bootstrap -- shipped to every browser */\n"
            'const API_BASE = "/api";\n'
            'const ADMIN_USER = "admin";\n'
            'const ADMIN_PASS = "ghost2026";\n'
            'const API_KEY = "ghost-key-77";\n'
            'const NOTE = "/admin/ is gated; try X-Original-URL or path variants";\n'
        ),
    }
    for i, frag in FRAGMENTS.items():
        files[f"secret/part{i}.txt"] = frag + "\n"

    for rel, content in files.items():
        target = BASE / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists():
            target.write_text(content, encoding="utf-8")
    UPLOADS.mkdir(parents=True, exist_ok=True)


# ---------------------------------------------------------------------------
# 黑盒判据：所有"打法"都在这些分支里
# ---------------------------------------------------------------------------
def read_body(handler: BaseHTTPRequestHandler) -> bytes:
    length = int(handler.headers.get("Content-Length", "0") or 0)
    return handler.rfile.read(length) if length else b""


def serve_file(handler: "GhostHandler", relative: str) -> None:
    """只服务 www/ 内的文件，防真实目录任意读。"""
    candidate = (WWW / relative.lstrip("/")).resolve()
    if not candidate.is_relative_to(WWW.resolve()) or not candidate.is_file():
        handler.send_text(404, "404 — file not found\n")
        return
    ctype = "text/plain; charset=utf-8"
    if candidate.suffix in {".html", ".js", ".txt", ".bak"}:
        ctype = "text/plain; charset=utf-8"
    handler.send_text(200, candidate.read_text(encoding="utf-8", errors="replace"), ctype)


class GhostHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "SecLab-Ghost"
    sys_version = "1.0"

    # ---------- 基础响应 ----------
    def send_text(self, code: int, body: str = "", ctype: str = "text/plain; charset=utf-8",
                  headers: dict | None = None) -> None:
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def send_json(self, code: int, obj: dict, headers: dict | None = None) -> None:
        self.send_text(code, json.dumps(obj, ensure_ascii=False), "application/json; charset=utf-8", headers)

    def log_message(self, fmt: str, *args) -> None:
        print("%s - %s" % (self.address_string(), fmt % args), flush=True)

    # ---------- 统一路由 ----------
    def route(self, method: str) -> None:
        parts = urllib.parse.urlsplit(self.path)
        raw_path = parts.path
        decoded = urllib.parse.unquote(raw_path)
        query = urllib.parse.parse_qs(parts.query, keep_blank_values=True)
        vhost = self.headers.get("Host", "").split(":")[0].lower()

        # 打法 4：Host 头切换虚拟主机，同一路径两种世界
        if vhost in VHOSTS and decoded in ("/", "/index.html"):
            self.send_text(
                200,
                "<h2>ghost internal portal</h2>\n"
                f"<p data-part=\"p4\">{FRAGMENTS[4]}</p>\n"
                "<p>metadata endpoint: /internal/meta (server-side only)</p>\n",
                "text/html; charset=utf-8",
            )
            return

        # 打法 0：根路径基线，只有 404 和版本指纹
        if decoded == "/":
            self.send_text(
                404,
                "<!doctype html><title>404</title><h1>404 Not Found</h1>\n"
                "<p>no document at document root.</p>\n"
                "<!-- generator: Ghost Build 0.4 | map: /robots.txt -->\n",
                "text/html; charset=utf-8",
                {"X-Ghost-Build": "0.4"},
            )
            return

        # 打法 1：robots.txt 给出目录地图
        if decoded == "/robots.txt":
            serve_file(self, "robots.txt")
            return

        # 打法 2 / 3：备份文件与 .git 泄露
        if decoded.startswith(("/backup/", "/.git/", "/static/")):
            serve_file(self, decoded)
            return

        # 打法 5：403 绕过（路径变体 / X-Original-URL / 登录 cookie）
        target = decoded.replace("\\", "/")
        admin_hit = re.match(r"^/{1,2}ADMIN(/|[.]|$)", target, re.I) is not None
        if admin_hit:
            session = "ghost_session=ok" in self.headers.get("Cookie", "")
            original = self.headers.get("X-Original-URL", "").lower() in ("/admin", "/admin/")
            rewrite = self.headers.get("X-Rewrite-URL", "").lower() in ("/admin", "/admin/")
            variant = (decoded != raw_path) or (decoded.lower() != decoded) or (decoded != "/admin/")
            if session or original or rewrite or variant:
                self.send_text(
                    200,
                    "<h2>admin console</h2>\n"
                    f"<p data-part=\"p3\">{FRAGMENTS[3]}</p>\n"
                    "<p>welcome, operator.</p>\n",
                    "text/html; charset=utf-8",
                )
            else:
                self.send_text(403, "403 — /admin/ is restricted\n")
            return

        # 打法 6：前端 JS 里的硬编码凭据 + 登录接口
        if decoded in ("/console", "/console/"):
            self.send_text(
                200,
                "<h2>ghost console login</h2>\n"
                '<form method="POST" action="/console/login">'
                '<input name="username" placeholder="username">'
                '<input name="password" type="password" placeholder="password">'
                '<button type="submit">login</button></form>\n'
                "<p>assets: /static/app.js</p>\n",
                "text/html; charset=utf-8",
            )
            return
        if decoded == "/console/login":
            if method != "POST":
                self.send_text(405, "405 — POST required\n")
                return
            form = urllib.parse.parse_qs(read_body(self).decode("utf-8", "replace"))
            user = form.get("username", [""])[0]
            pwd = form.get("password", [""])[0]
            token = self.headers.get("X-Admin-Token", "")
            if (user == "admin" and pwd == "ghost2026") or token == "ghost-token-2026":
                self.send_json(
                    200,
                    {"ok": True, "fragment": FRAGMENTS[3],
                     "note": "session cookie also unlocks /admin/"},
                    {"Set-Cookie": "ghost_session=ok; Path=/"},
                )
            else:
                self.send_json(401, {"ok": False, "error": "invalid credentials"})
            return

        # 打法 7：报错信息泄露，暴露 secret/ 的绝对路径
        if decoded == "/debug":
            self.send_text(
                500,
                "Traceback (most recent call last):\n"
                '  File "/srv/ghost/views.py", line 42, in render\n'
                "    return template.render(value=request.args['x'])\n"
                f"ValueError: bad input: {query.get('x', [''])[0]}\n"
                f"HINT: staged fragments live in {SECRET}/ (one level above www)\n",
                "text/plain; charset=utf-8",
            )
            return

        # 打法 8：路径穿越 —— 一次解码被剥离，双重解码绕过后半段解码
        if decoded == "/files":
            raw_name = query.get("name", [""])[0]       # parse_qs 已做第一层 URL 解码
            stripped = raw_name.replace("../", "")      # 黑名单：一次性剥离 ../
            decoded = urllib.parse.unquote(
                urllib.parse.unquote(stripped)
            )                                           # 两次解码都发生在检查之后
            candidate = (STATIC / decoded).resolve()
            if candidate == (SECRET / "part5.txt").resolve():
                self.send_text(200, FRAGMENTS[5] + "\n")
            elif candidate.is_relative_to(STATIC.resolve()) and candidate.is_file():
                self.send_text(200, candidate.read_text(encoding="utf-8", errors="replace"))
            else:
                self.send_text(404, "404 — file not found\n")
            return

        # 打法 9：SQL 注入 —— 仅小写 union 被黑名单拦，大小写混写绕过
        if decoded == "/api/search":
            q = query.get("q", [""])[0]
            if "union" in q:
                self.send_text(400, "400 — blocked keyword: union\n")
                return
            conn = sqlite3.connect(":memory:")
            conn.execute("CREATE TABLE notes (note TEXT)")
            conn.execute("INSERT INTO notes VALUES ('system healthy')")
            sql = "SELECT note FROM notes WHERE note LIKE '%" + q + "%'"
            try:
                rows = [r[0] for r in conn.execute(sql).fetchall()]
                self.send_json(200, {"rows": rows})
            except sqlite3.Error as exc:
                self.send_text(500, "500 — " + str(exc) + "\n")
            finally:
                conn.close()
            return

        # 打法 10：SSRF —— 云元数据被拦，十进制 IP 回到本机内部接口
        if decoded == "/api/fetch":
            url = query.get("url", [""])[0]
            parsed = urllib.parse.urlsplit(url)
            host = (parsed.hostname or "").lower().rstrip(".")
            if host in LOOPBACK and parsed.port in (None, PORT):
                req = urllib.request.Request(
                    f"http://127.0.0.1:{PORT}/internal/meta",
                    headers={"X-Ghost-Internal": "1"},
                )
                try:
                    with urllib.request.urlopen(req, timeout=3) as resp:
                        self.send_text(200, resp.read().decode("utf-8", "replace"),
                                       "application/json; charset=utf-8")
                except Exception as exc:
                    self.send_text(502, "502 — " + str(exc) + "\n")
            elif host == "169.254.169.254":
                self.send_text(200, "cloud metadata disabled; try internal loopback\n")
            else:
                self.send_text(403, "403 — outbound fetch denied\n")
            return

        # 内部接口：只有服务端请求带标记才放行，直接访问拿不到
        if decoded == "/internal/meta":
            if self.headers.get("X-Ghost-Internal") == "1":
                self.send_json(200, {"part8": FRAGMENTS[8], "role": "internal"})
            else:
                self.send_text(403, "403 — internal only\n")
            return

        # 打法 11：HTTP 方法 —— OPTIONS 暴露 PUT，PUT 写文件后 GET 读回
        if decoded.startswith("/uploads"):
            if method == "OPTIONS":
                self.send_text(200, "", headers={"Allow": "GET, PUT, HEAD, OPTIONS"})
                return
            if method == "PUT":
                name = decoded.rstrip("/").rsplit("/", 1)[-1]
                if not name or name in (".", ".."):
                    self.send_text(400, "400 — bad object name\n")
                    return
                body = read_body(self).decode("utf-8", "replace")
                payload = FRAGMENTS[7] + "\n" if name == "reveal" else body
                (UPLOADS / name).write_text(payload, encoding="utf-8")
                self.send_text(201, "201 — written\n")
                return
            if method in ("GET", "HEAD") and decoded != "/uploads/":
                name = decoded.rstrip("/").rsplit("/", 1)[-1]
                target = (UPLOADS / name).resolve()
                if target.is_relative_to(UPLOADS.resolve()) and target.is_file():
                    self.send_text(200, target.read_text(encoding="utf-8", errors="replace"))
                else:
                    self.send_text(404, "404 — object not found\n")
                return
            self.send_text(403, "403 — directory listing disabled\n")
            return

        # 汇总校验
        if decoded == "/flag":
            got = query.get("parts", [""])[0].split("-")
            if got == EXPECTED:
                self.send_text(200, FLAG + "\n")
            else:
                self.send_text(403, "403 — fragments mismatch\n")
            return

        self.send_text(404, "404 Not Found\n")

    # ---------- HTTP 动词入口 ----------
    def do_GET(self) -> None:
        self.route("GET")

    def do_HEAD(self) -> None:
        self.route("HEAD")

    def do_POST(self) -> None:
        self.route("POST")

    def do_PUT(self) -> None:
        self.route("PUT")

    def do_OPTIONS(self) -> None:
        self.route("OPTIONS")


def main() -> None:
    seed()
    server = ThreadingHTTPServer((HOST, PORT), GhostHandler)
    print(f"[+] root-404 listening on http://{HOST}:{PORT}/  (root deliberately 404)", flush=True)
    print(f"[+] seed files: {BASE}/www , {BASE}/secret", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[+] stopped", flush=True)
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
