#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
login-no-creds：一个「什么都没有」的登录靶场
==========================================================
场景：给你一个登录页，没有账号、没有密码、没有注册入口。怎么测？

本靶场故意埋了 6 条线索，对应黑盒测试的完整思路：
  1. 信息收集  —— HTML 注释 / robots.txt / backup.sql 泄露
  2. 报错回显  —— 单引号触发 SQL 语法错误，证明存在注入点
  3. 万能密码  —— ' OR '1'='1' -- 绕过登录
  4. 用户枚举  —— 「用户不存在」与「密码错误」响应不同
  5. 弱口令    —— backup.sql 里泄露的账号密码可直接登录
  6. 布尔盲注  —— /blind 接口吞掉报错，只回真假，必须逐位读 secret

后端用 sqlite3 + 字符串拼接（故意的漏洞写法），全部标准库，零依赖。

启动：python3 server.py [端口]   默认 8765
停止：Ctrl+C
仅供本地授权环境练习。
"""

import http.server
import socketserver
import sqlite3
import sys

# ---------------------------------------------------------------------------
# 全局配置：端口、flag、内存数据库
# 用内存库，重启即还原，避免污染文件
# ---------------------------------------------------------------------------
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
FLAG = "flag{no_creds?_just_test_the_login}"
# 盲注专用 flag：放在 secret 表里，不在登录成功响应里出现，
# 也没有任何信息泄露入口能直接读到 —— 只能靠布尔盲注一位位猜出来
BLIND_SECRET = "flag{b00lean_bl1nd_0ne_b1t_at_a_t1me}"

conn = sqlite3.connect(":memory:", check_same_thread=False)
conn.execute("CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT)")
conn.executemany(
    "INSERT INTO users(username,password,role) VALUES(?,?,?)",
    [
        ("admin", "Adm1n@2024", "admin"),   # 正常管理员，密码够强，爆破不出来
        ("guest", "guest123", "user"),      # 弱口令，backup.sql 会泄露
        ("test", "test", "user"),           # 前端注释里直接写了
    ],
)
# 盲注关卡的目标数据：一张只有 flag 的表
conn.execute("CREATE TABLE secret(id INTEGER PRIMARY KEY, value TEXT)")
conn.execute("INSERT INTO secret(value) VALUES(?)", (BLIND_SECRET,))
conn.commit()

# ---------------------------------------------------------------------------
# 登录校验：故意的字符串拼接（漏洞核心）
# 三条分支刻意设计成互不干扰，方便逐条验证：
#   - SQL 语法错  -> 回显异常信息（报错注入入口）
#   - 查到记录    -> 登录成功
#   - 查不到      -> 再查一次用户名，区分「用户不存在」和「密码错误」（枚举点）
# ---------------------------------------------------------------------------
def check_login(user, pwd):
    sql = "SELECT id,username,role FROM users WHERE username='%s' AND password='%s'" % (user, pwd)
    try:
        row = conn.execute(sql).fetchone()
    except Exception as e:
        # 报错回显：把数据库异常原样吐给页面，这是探测注入点最直接的证据
        return False, "SQL ERROR: %s" % e

    if row:
        return True, "Welcome, %s! role=%s<br>FLAG: %s" % (row[1], row[2], FLAG)

    # 登录失败后，单独确认用户名是否存在 —— 这就是用户枚举的根源
    try:
        exists = conn.execute("SELECT 1 FROM users WHERE username='%s'" % user).fetchone()
    except Exception:
        exists = None
    if exists:
        return False, "密码错误"
    return False, "用户不存在"

# ---------------------------------------------------------------------------
# 盲注校验：和 /login 共用同一套拼接 SQL，但对外完全不同
#   - 报错被吞：SQL 语法错一律返回「失败」响应，不暴露任何数据库信息
#   - 响应统一：成功 / 失败两种模板，没有 flag、没有 role、没有用户名
#   - 但注入点还在：username 里的 ' AND (条件) -- 能让查询按条件真假返回
# 于是「登录成功与否」变成一个布尔 oracle，可用来逐位读 secret 表
# ---------------------------------------------------------------------------
def check_blind(user, pwd):
    sql = "SELECT id FROM users WHERE username='%s' AND password='%s'" % (user, pwd)
    try:
        row = conn.execute(sql).fetchone()
    except Exception:
        # 关键：和「登录失败」返回一模一样的响应，探测者看不到任何报错
        return False
    return row is not None


# ---------------------------------------------------------------------------
# 页面模板：HTML 注释里故意留了「测试账号」线索（信息收集第 1 站）
# ---------------------------------------------------------------------------
LOGIN_PAGE = """<!DOCTYPE html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>Secure Login</title></head>
<body>
<!-- dev note: test account left for QA - test / test (remove before prod!) -->
<h2>Sign in</h2>
<form method="POST" action="/login">
  username: <input name="username"><br>
  password: <input name="password" type="password"><br>
  <button type="submit">Login</button>
</form>
<p><a href="/blind">hardened login (beta)</a></p>
</body>
</html>"""

# 盲注登录页：外观一样，response 不再告诉你好友什么
BLIND_PAGE = """<!DOCTYPE html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>Login</title></head>
<body>
<h2>Sign in</h2>
<form method="POST" action="/blind">
  username: <input name="username"><br>
  password: <input name="password" type="password"><br>
  <button type="submit">Login</button>
</form>
</body>
</html>"""

ROBOTS = """User-agent: *
Disallow: /backup.sql
Disallow: /admin/
"""

BACKUP_SQL = """-- database dump (LEAKED)
INSERT INTO users VALUES(1,'admin','Adm1n@2024','admin');
INSERT INTO users VALUES(2,'guest','guest123','user');
INSERT INTO users VALUES(3,'test','test','user');
"""

# ---------------------------------------------------------------------------
# HTTP 处理器：只实现 GET（信息收集）和 POST /login（注入点）
# ---------------------------------------------------------------------------
class Handler(http.server.BaseHTTPRequestHandler):
    def _send(self, code, body, ctype="text/html; charset=utf-8"):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Powered-By", "SecLab/0.1")   # 响应头也留了个指纹
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/":
            self._send(200, LOGIN_PAGE)
        elif self.path == "/robots.txt":
            self._send(200, ROBOTS, "text/plain; charset=utf-8")
        elif self.path == "/backup.sql":
            self._send(200, BACKUP_SQL, "text/plain; charset=utf-8")
        elif self.path == "/blind":
            self._send(200, BLIND_PAGE)
        else:
            self._send(404, "404 Not Found", "text/plain; charset=utf-8")

    def do_POST(self):
        is_blind = self.path == "/blind"
        if self.path != "/login" and not is_blind:
            self._send(404, "404 Not Found", "text/plain; charset=utf-8")
            return
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode("utf-8", "ignore")
        # 解析表单：urllib.parse 自动做 URL 解码
        from urllib.parse import parse_qs
        data = parse_qs(raw)
        user = data.get("username", [""])[0]
        pwd = data.get("password", [""])[0]

        if is_blind:
            # 盲注关卡：成功和失败只差一个词，其他全一样（连状态码都是 200）
            ok = check_blind(user, pwd)
            self._send(200, "Login successful" if ok else "Login failed")
            return

        ok, msg = check_login(user, pwd)
        self._send(200, ("<h3>OK</h3>" if ok else "<h3>Fail</h3>") + msg)

    def log_message(self, fmt, *args):
        # 保留访问日志，爆破/枚举时能看到请求节奏
        sys.stderr.write("[http] %s - %s\n" % (self.address_string(), fmt % args))


# ---------------------------------------------------------------------------
# 多线程启动：爆破时会有并发请求，ThreadingHTTPServer 不会串行阻塞
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True

    srv = Server(("127.0.0.1", PORT), Handler)
    print("[*] login-no-creds listening on http://127.0.0.1:%d" % PORT)
    print("[*] Ctrl+C to stop")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] stopped")
        srv.server_close()
