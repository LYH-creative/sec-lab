#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
sso-login：统一认证（CAS 风格单点登录）登录靶场
==================================================================
场景：你只拿到一个统一认证登录页，和一个叫 service 的回调参数。怎么测？

模拟的真实架构（每一步都可以在浏览器/脚本里复现）：
  用户 -> 业务系统 /app/ -> 302 到统一认证 /login?service=<回调URL>
  用户在登录页提交账号密码 -> 服务端生成 ST（Service Ticket）-> 302 回 service?ticket=ST-xxx
  业务系统拿 ST 调 /serviceValidate 换身份和 JWT -> 写 cookie 建立会话

故意埋的关卡（对应统一认证高频漏洞）：
  L1 正常走一遍  —— 登录页 HTML 注释泄露 guest 账号；先搞清楚 service 是干什么的
  L2 开放重定向  —— /login 的 service 完全不校验，ST 被带到任意地址（攻击者页面）
  L3 白名单绕过  —— /login2 用 startswith 校验，用 URL userinfo（@）骗过前缀判断
  L4 票据重放    —— /serviceValidate 用掉 ST 后不销毁，同一个 ST 可反复换身份
  L5 JWT 弱密钥  —— 票据 token 用 secret 签名，可离线伪造 admin 进管理页
  对照入口 /login3 —— 严格白名单 + 一次性票据 + 强随机密钥，证明上面都能修

全部标准库，零依赖。
启动：python3 server.py [端口]     默认 8766
停止：Ctrl+C
仅供本地授权环境练习。
"""

import base64
import hashlib
import hmac
import html
import http.server
import json
import os
import socketserver
import sys
from urllib.parse import parse_qs, quote, urlparse

# ---------------------------------------------------------------------------
# 基础配置：端口、业务系统地址、账号库
# ---------------------------------------------------------------------------
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8766
BASE = "http://127.0.0.1:%d" % PORT
APP_SERVICE = BASE + "/app/"

USERS = {
    "admin": {"password": "Adm1n@2024", "role": "admin"},
    "guest": {"password": "guest123", "role": "user"},
}

FLAGS = {
    "smoke": "flag{sso_first_login_smoke_test}",
    "redirect": "flag{open_redirect_steals_service_ticket}",
    "allowlist": "flag{allowlist_prefix_bypass_via_userinfo}",
    "replay": "flag{service_ticket_never_consumed}",
    "jwt": "flag{weak_jwt_secret_admin_impersonation}",
}

# JWT_KEY 是漏洞本体：弱密钥；HARD_KEY 是对照入口用的强随机密钥（每次启动都变）
JWT_KEY = b"secret"
HARD_KEY = os.urandom(32)

tickets = {}   # ST -> 票据记录
captured = []  # 攻击者站点捕获到的 ticket 列表
seq = [0]      # 票据自增序号，用 list 包裹避免在函数里写 global


# ---------------------------------------------------------------------------
# JWT 工具：手写 HS256，不引第三方库
# b64url 去掉了 padding，解码时补回来
# ---------------------------------------------------------------------------
def _b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def make_token(user, role, hardened=False):
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {"sub": user, "role": role, "iss": "seclab-sso"}
    h = _b64u(json.dumps(header, separators=(",", ":")).encode())
    p = _b64u(json.dumps(payload, separators=(",", ":")).encode())
    key = HARD_KEY if hardened else JWT_KEY
    s = _b64u(hmac.new(key, (h + "." + p).encode(), hashlib.sha256).digest())
    return h + "." + p + "." + s


def verify_token(token, hardened=False):
    try:
        h, p, s = token.split(".")
        key = HARD_KEY if hardened else JWT_KEY
        expect = _b64u(hmac.new(key, (h + "." + p).encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(s, expect):
            return None
        if json.loads(_b64u_decode(h)).get("alg") != "HS256":
            return None
        return json.loads(_b64u_decode(p))
    except Exception:
        return None


# ---------------------------------------------------------------------------
# 三种 service 校验策略 —— 靶场的核心对照
#   weak_allowlist：只做字符串前缀判断，@ 用户info 语法能骗过去
#   strict_allowlist：逐段解析，禁止 userinfo，路径精确匹配
# ---------------------------------------------------------------------------
def weak_allowlist(service):
    return service.startswith(BASE)


def strict_allowlist(service):
    u = urlparse(service)
    return (
        u.scheme == "http"
        and u.hostname == "127.0.0.1"
        and u.port == PORT
        and u.username is None
        and u.path == "/app/"
    )


def issue_ticket(user, service, level, hardened=False):
    seq[0] += 1
    st = "ST-%d-%s" % (seq[0], os.urandom(4).hex())
    tickets[st] = {
        "user": user,
        "role": USERS[user]["role"],
        "service": service,
        "used": 0,
        "level": level,
        "hardened": hardened,
    }
    return st


# ---------------------------------------------------------------------------
# 登录页模板：HTML 注释里留测试账号，和 login-no-creds 保持同一手感
# 页面底部列出三个入口，方便手动切着对比
# ---------------------------------------------------------------------------
def login_page(svc, action):
    q = quote(svc, safe="")
    links = (
        '<a href="/login?service=%s">/login</a> · '
        '<a href="/login2?service=%s">/login2（前缀白名单）</a> · '
        '<a href="/login3?service=%s">/login3（修复对照）</a>'
    ) % (q, q, q)
    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>统一身份认证</title></head>
<body>
<h2>统一身份认证 · SecLab SSO</h2>
<p>业务系统回调 service：<code>{html.escape(svc)}</code></p>
<!-- QA note: 测试账号 guest / guest123 忘了删（上线前记得清掉） -->
<form method="POST" action="{action}">
  <input type="hidden" name="service" value="{html.escape(svc)}">
  用户名 <input name="username"><br>
  密码　 <input name="password" type="password"><br>
  <button type="submit">登录</button>
</form>
<hr>
<p>三个入口：{links}</p>
</body>
</html>"""


# ---------------------------------------------------------------------------
# HTTP 处理器
# ---------------------------------------------------------------------------
class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _send(self, code, body, ctype="text/html; charset=utf-8", headers=None):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Powered-By", "SecLab-SSO/0.1")  # 响应头指纹，方便识别架构
        for k, v in (headers or []):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _json(self, obj, code=200, headers=None):
        self._send(code, json.dumps(obj, ensure_ascii=False), "application/json", headers)

    def _redirect(self, location):
        self._send(
            302,
            "<a href='%s'>redirect</a>" % html.escape(location),
            headers=[("Location", location)],
        )

    def _query(self):
        if "?" not in self.path:
            return {}
        return parse_qs(self.path.split("?", 1)[1], keep_blank_values=True)

    def _cookie(self, name):
        for part in self.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == name:
                return v
        return ""

    # ---------------- GET ----------------
    def do_GET(self):
        path = self.path.split("?", 1)[0]
        q = self._query()

        if path == "/":
            # 模拟业务系统把未登录用户踢到统一认证
            self._redirect("/login?service=" + quote(APP_SERVICE, safe=""))
            return

        if path in ("/login", "/login2", "/login3"):
            svc = q.get("service", [APP_SERVICE])[0]
            self._send(200, login_page(svc, path))
            return

        if path == "/serviceValidate":
            self._validate(q)
            return

        if path == "/app/":
            self._app()
            return

        if path == "/app/admin":
            self._app_admin(q)
            return

        if path == "/evil/capture":
            self._capture(q)
            return

        if path == "/evil/log":
            self._json({"captured": captured})
            return

        self._send(404, "404 Not Found", "text/plain; charset=utf-8")

    def _validate(self, q):
        svc = q.get("service", [""])[0]
        st = q.get("ticket", [""])[0]
        rec = tickets.get(st)
        if rec is None:
            self._json({"error": "invalid ticket"}, 400)
            return

        hardened = rec["hardened"] or q.get("hardened", ["0"])[0] == "1"
        if hardened and svc != rec["service"]:
            self._json({"error": "service mismatch"}, 400)
            return
        if hardened and rec["used"] >= 1:
            self._json({"error": "ticket already consumed"}, 400)
            return

        rec["used"] += 1
        token = make_token(rec["user"], rec["role"], hardened)
        body = {
            "user": rec["user"],
            "role": rec["role"],
            "token": token,
            "times_used": rec["used"],
        }
        # 漏洞：票据不销毁。第二次拿同一个 ST 来换，才会吐出 L4 的 flag
        if not hardened and rec["used"] >= 2:
            body["flag"] = FLAGS["replay"]
        self._json(body, 200, [("Set-Cookie", "sso_token=%s; Path=/; HttpOnly" % token)])

    def _app(self):
        payload = verify_token(self._cookie("sso_token"))
        if payload is None:
            self._send(401, "请先登录：<a href='/'>统一认证</a>")
            return
        name = html.escape(str(payload.get("sub", "")))
        role = html.escape(str(payload.get("role", "")))
        body = "<h3>业务系统 /app/</h3><p>当前用户：%s · 角色：%s</p>" % (name, role)
        if payload.get("role") == "admin":
            body += "<p>管理员，请进 <a href='/app/admin'>/app/admin</a></p>"
        else:
            body += "<p>FLAG: %s</p>" % FLAGS["smoke"]
            body += "<p>提示：管理员页面 <a href='/app/admin'>/app/admin</a></p>"
        self._send(200, body)

    def _app_admin(self, q):
        hardened = q.get("hardened", ["0"])[0] == "1"
        payload = verify_token(self._cookie("sso_token"), hardened=hardened)
        if payload is None:
            self._send(403, "403：token 无效，或签名密钥不匹配")
            return
        if payload.get("role") != "admin":
            self._send(
                403,
                "403：仅管理员可访问，当前角色 %s" % html.escape(str(payload.get("role"))),
            )
            return
        self._send(200, "<h3>admin panel</h3><p>FLAG: %s</p>" % FLAGS["jwt"])

    def _capture(self, q):
        # 模拟攻击者站点：受害者被重定向过来时，URL 里的 ST 就被记下来了
        st = q.get("ticket", [""])[0]
        rec = tickets.get(st)
        captured.append({"ticket": st, "user": rec["user"] if rec else "unknown"})
        if rec is None:
            self._send(200, "captured unknown ticket")
            return
        level_flags = {2: FLAGS["redirect"], 3: FLAGS["allowlist"]}
        flag = level_flags.get(rec["level"], "no flag for this level")
        self._send(
            200,
            "<h3>attacker site captured ticket</h3><p>ST: %s</p><p>FLAG: %s</p>"
            % (html.escape(st), html.escape(flag)),
        )

    # ---------------- POST ----------------
    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if path not in ("/login", "/login2", "/login3"):
            self._send(404, "404 Not Found", "text/plain; charset=utf-8")
            return

        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode("utf-8", "ignore")
        data = parse_qs(raw, keep_blank_values=True)
        user = data.get("username", [""])[0]
        pwd = data.get("password", [""])[0]
        svc = data.get("service", [""])[0]

        if user not in USERS or USERS[user]["password"] != pwd:
            self._send(200, "<h3>登录失败</h3><p>账号或密码错误</p>")
            return

        # 三个入口，三种 service 校验策略 —— 这是整场对比的关键
        if path == "/login":
            pass  # L2：压根不校验，service 写哪就跳哪
        elif path == "/login2":
            if not weak_allowlist(svc):
                self._send(200, "<h3>登录失败</h3><p>service 未通过前缀白名单</p>")
                return
        else:
            if not strict_allowlist(svc):
                self._send(200, "<h3>登录失败</h3><p>service 未通过严格校验</p>")
                return

        # level 决定把 ST 带到攻击者页面时，捕获端点发哪个 flag
        if path == "/login":
            level = 2 if "evil" in svc else 1
        elif path == "/login2":
            level = 3
        else:
            level = 4

        st = issue_ticket(user, svc, level, hardened=(path == "/login3"))
        sep = "&" if "?" in svc else "?"
        self._redirect(svc + sep + "ticket=" + quote(st, safe=""))

    def log_message(self, fmt, *args):
        sys.stderr.write("[http] %s - %s\n" % (self.address_string(), fmt % args))


# ---------------------------------------------------------------------------
# 多线程启动：登录爆破/并发请求时不会互相阻塞
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True

    srv = Server(("127.0.0.1", PORT), Handler)
    print("[*] sso-login listening on %s" % BASE)
    print("[*] 登录入口：%s/login?service=%s" % (BASE, quote(APP_SERVICE, safe="")))
    print("[*] Ctrl+C to stop")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] stopped")
        srv.server_close()
