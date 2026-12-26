#!/usr/bin/env python3
"""受害者 Web 服务：带 SSRF 守卫的 URL 预览功能。

漏洞本质（TOCTOU）：
    守卫阶段用 socket.gethostbyname(host) 解析一次，确认不是私网 IP；
    真正发请求时 urllib 会「再解析一次」。两次解析之间，恶意 DNS 把答案
    从公网 IP 换成内网 IP —— 检查的是好人，访问的是坏人。

对照接口：
    /fetch      有 TOCTOU 的版本（被重绑定打穿）
    /fetch_safe 修复版：解析一次拿到 IP 后直接连这个 IP，Host 头保留域名
                第二次不查 DNS，重绑定失效。

所有 HTTP 用 stdlib（http.server + urllib），不装第三方包。
"""

import ipaddress
import json
import socket
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

PORT = 19500
DNS_CTRL = "http://10.88.5.53:19581"


def read_flag(name: str) -> str:
    try:
        with open(f"/flags/{name}.flag", encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return "(flag file missing)"


def resolve_once(host: str) -> str:
    """一次 DNS 解析。容器的 /etc/resolv.conf 指向恶意 DNS。"""
    return socket.gethostbyname(host)


def is_blocked(ip: str) -> bool:
    """守卫规则：私网 / 回环 / 保留地址一律拒绝。"""
    addr = ipaddress.ip_address(ip)
    return addr.is_private or addr.is_loopback or addr.is_reserved or addr.is_link_local


def guarded_fetch(url: str, safe: bool):
    """返回 (status, payload_dict)。"""
    parsed = urlparse(url)
    host = parsed.hostname
    if not host:
        return 400, {"error": "missing host"}

    # ---- 检查阶段：第一次解析 ----
    checked_ip = resolve_once(host)
    if is_blocked(checked_ip):
        return 403, {
            "error": "blocked private address",
            "checked_ip": checked_ip,
            "hint": read_flag("l2"),
        }

    if safe:
        # 修复版：握手和请求用同一个 IP，Host 头保留域名，不查第二次 DNS。
        # 这样浏览器/服务端看到的 Host 还是 rebind.lab，但连接的是已校验的 IP。
        target = f"http://{checked_ip}:{parsed.port or 80}{parsed.path or '/'}"
        req = urllib.request.Request(target, headers={"Host": host})
    else:
        # 漏洞版：把原始 URL 直接交给 urllib，它内部会再解析一次 host。
        # 恶意 DNS 的 TTL=0，第二次解析落到内网 IP —— 这就是重绑定窗口。
        target = url
        req = urllib.request.Request(target)

    # ---- 使用阶段：safe=False 时发生第二次解析 ----
    try:
        with urllib.request.urlopen(req, timeout=4) as resp:
            body = resp.read().decode("utf-8", "replace")
            return 200, {
                "checked_ip": checked_ip,
                "target": target,
                "host_header": host if safe else parsed.netloc,
                "body": body,
            }
    except Exception as exc:  # noqa: BLE001 - 靶场要把异常原样回给玩家看
        payload = {
            "error": f"{type(exc).__name__}: {exc}",
            "checked_ip": checked_ip,
            "target": target,
        }
        if safe:
            # 修复版连不上内网 —— 这本身就是修复生效的证据，发 L5 凭证
            payload["fix_proof"] = read_flag("l5")
        return 502, payload


class Handler(BaseHTTPRequestHandler):
    def _send(self, status: int, obj):
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path == "/":
            self._send(200, {
                "service": "URL preview with SSRF guard",
                "endpoints": ["/fetch?url=", "/fetch_safe?url=", "/reset", "/state"],
                "flags": "L2 in guard 403; L3/L4 on internal service",
            })
        elif path in ("/fetch", "/fetch_safe"):
            url = qs.get("url", [""])[0]
            status, payload = guarded_fetch(url, safe=(path == "/fetch_safe"))
            self._send(status, payload)
        elif path in ("/reset", "/state"):
            try:
                suffix = "?name=" + qs["name"][0] if "name" in qs else ""
                with urllib.request.urlopen(DNS_CTRL + path + suffix, timeout=3) as r:
                    body = r.read().decode("utf-8")
                self._send(200, json.loads(body))
            except Exception as exc:  # noqa: BLE001
                self._send(502, {"error": str(exc)})
        elif path == "/flag":
            # L5：修复对照的凭证，证明 pin IP 让重绑定失效
            self._send(200, {"flag": read_flag("l5")})
        else:
            self._send(404, {"error": "not found"})

    def log_message(self, fmt, *args):
        print("[victim] " + (fmt % args), flush=True)


def main():
    print(f"[victim] HTTP {PORT} ready", flush=True)
    print(f"[victim] resolver -> {socket.gethostbyname('dns')}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
