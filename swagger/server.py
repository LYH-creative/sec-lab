#!/usr/bin/env python3
# =============================================================================
#  Swagger 未授权靶场 —— 纯标准库 HTTP 服务
#
#  四关共用这一份文件，用 --level 指定关卡、--port 指定监听端口。
#  每关只改「哪些端点开放 / 哪些接口要鉴权」，底层路由完全一致：
#  练的是同一个配置错误在不同形态下的表现，而不是四套不同代码。
#
#  L1  默认暴露   /swagger-ui.html + /v2/api-docs 直接可读，文档里挂着 admin 接口
#  L2  隐藏分组   默认 api-docs 是干净的，敏感接口藏在 ?group=internal 分组
#  L3  非标准路径 UI 换成 /doc.html，文档换成 /v3/api-docs（Knife4j / springdoc 风格）
#  L4  修复对照   所有 Swagger 端点 401，敏感业务接口 403（反向判据）
#
#  启动示例：python3 server.py --level 1 --port 19700
# =============================================================================

import argparse
import json
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse


# -----------------------------------------------------------------------------
#  关卡配置：路径清单 + 开关。改这里就能加关卡，不用动 handler。
# -----------------------------------------------------------------------------
LEVELS = {
    1: {
        "name": "L1 默认暴露",
        "ui_paths": ("/swagger-ui.html", "/swagger-ui/", "/swagger-ui/index.html"),
        "doc_paths": ("/v2/api-docs",),
        "res_paths": ("/swagger-resources", "/swagger-resources/configuration/ui"),
        "doc_url": "/v2/api-docs",
        "groups": False,
        "flag_path": "/api/admin/flag",
        "flag": "SECLAB{SWAGGER_UNAUTH_L1_DEFAULT_EXPOSURE}",
        "auth_swagger": False,
        "auth_flag": False,
    },
    2: {
        "name": "L2 隐藏分组",
        "ui_paths": ("/swagger-ui.html",),
        "doc_paths": ("/v2/api-docs",),
        "res_paths": ("/swagger-resources",),
        "doc_url": "/v2/api-docs",
        "groups": True,
        "flag_path": "/api/internal/debug",
        "flag": "SECLAB{SWAGGER_UNAUTH_L2_HIDDEN_GROUP}",
        "auth_swagger": False,
        "auth_flag": False,
    },
    3: {
        "name": "L3 非标准路径",
        "ui_paths": ("/doc.html",),
        "doc_paths": ("/v3/api-docs",),
        "res_paths": (),
        "doc_url": "/v3/api-docs",
        "groups": False,
        "flag_path": "/api/ops/secret",
        "flag": "SECLAB{SWAGGER_UNAUTH_L3_ALT_PATH}",
        "auth_swagger": False,
        "auth_flag": False,
    },
    4: {
        "name": "L4 修复对照",
        "ui_paths": ("/swagger-ui.html", "/doc.html"),
        "doc_paths": ("/v2/api-docs", "/v3/api-docs"),
        "res_paths": ("/swagger-resources",),
        "doc_url": "/v2/api-docs",
        "groups": False,
        "flag_path": "/api/admin/flag",
        "flag": "SECLAB{SWAGGER_UNAUTH_L4_SHOULD_NOT_LEAK}",
        "auth_swagger": True,
        "auth_flag": True,
    },
}


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


# -----------------------------------------------------------------------------
#  api-docs 生成：L3 用 OpenAPI 3.0，其余用 Springfox 风格的 Swagger 2.0。
#  文档里故意留了 credentials 示例值 —— real world 里 api-docs 常泄露这类字段。
# -----------------------------------------------------------------------------
def build_doc(level, cfg, group):
    if level == 3:
        return {
            "openapi": "3.0.1",
            "info": {
                "title": "SecLab Ops API",
                "version": "2.0.0",
                "description": "springdoc-openapi 风格，文档挂在非标准路径",
            },
            "servers": [{"url": "/"}],
            "paths": {
                "/api/health": {
                    "get": {"summary": "健康检查", "responses": {"200": {"description": "OK"}}}
                },
                cfg["flag_path"]: {
                    "get": {
                        "summary": "[OPS] 运维密钥接口 —— 未鉴权即可调用",
                        "responses": {"200": {"description": "返回运维密钥与 flag"}},
                    }
                },
            },
            "components": {
                "schemas": {
                    "OpsSecret": {
                        "type": "object",
                        "properties": {
                            "flag": {"type": "string", "example": "SECLAB{...}"},
                            "token": {"type": "string", "example": "ops-7f3a91c2"},
                        },
                    }
                }
            },
        }

    paths = {
        "/api/order/list": {
            "get": {
                "summary": "查询订单列表",
                "parameters": [
                    {"name": "page", "in": "query", "type": "integer", "example": 1}
                ],
                "responses": {"200": {"description": "OK"}},
            }
        },
        "/api/user/profile": {
            "get": {
                "summary": "读取用户资料",
                "responses": {"200": {"description": "OK"}},
            }
        },
    }

    if level == 1:
        paths[cfg["flag_path"]] = {
            "get": {
                "summary": "[ADMIN] 获取系统 flag —— 前端不展示，但文档泄露了路径",
                "responses": {"200": {"description": "返回 flag"}},
            }
        }
    elif level == 2 and group == "internal":
        paths[cfg["flag_path"]] = {
            "get": {
                "summary": "[INTERNAL] 调试接口 —— 只在 internal 分组里出现",
                "responses": {"200": {"description": "返回调试信息与 flag"}},
            }
        }
        paths["/actuator/env"] = {
            "get": {"summary": "环境变量（敏感）", "responses": {"200": {"description": "OK"}}}
        }

    return {
        "swagger": "2.0",
        "info": {
            "title": "SecLab Order API",
            "version": "1.0.0",
            "description": "订单服务 · 文档由 Swagger 自动生成",
        },
        "basePath": "/",
        "schemes": ["http"],
        "paths": paths,
        "definitions": {
            "UserProfile": {
                "type": "object",
                "properties": {
                    "username": {"type": "string", "example": "admin"},
                    "password": {"type": "string", "example": "SecLab@2026"},
                    "role": {"type": "string", "example": "ADMIN"},
                },
            }
        },
    }


def build_resources(cfg):
    """Swagger UI 的分组下拉框数据源。L2 靠它泄露 internal 分组名。"""
    if cfg["groups"]:
        return [
            {"name": "default", "url": "/v2/api-docs?group=default", "swaggerVersion": "2.0"},
            {"name": "internal", "url": "/v2/api-docs?group=internal", "swaggerVersion": "2.0"},
        ]
    return [{"name": "default", "url": cfg["doc_url"], "swaggerVersion": "2.0"}]


# -----------------------------------------------------------------------------
#  自包含的 Swagger UI 页面：不依赖 CDN，直接 fetch api-docs 渲染接口列表。
#  模拟真实 UI 的分组下拉框 + Try it out 按钮，方便手动练。
# -----------------------------------------------------------------------------
def render_ui(cfg):
    doc_url = cfg["doc_url"]
    show_groups = "true" if cfg["groups"] else "false"
    return """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>SecLab API - Swagger UI</title>
<style>
  body{margin:0;font:14px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;color:#3b4151;background:#fafafa}
  .top{background:#1b9f6e;color:#fff;padding:14px 22px}
  .top h1{margin:0;font-size:22px}.top small{font-weight:normal;opacity:.85}
  .top p{margin:4px 0 0;font-size:12px;opacity:.9}
  .wrap{max-width:960px;margin:22px auto;padding:0 18px}
  .bar{background:#fff;border:1px solid #d8dde3;border-radius:4px;padding:12px 16px;margin-bottom:14px}
  .op{background:#fff;border:1px solid #d8dde3;border-left:4px solid #61affe;margin-bottom:10px;border-radius:4px}
  .op h3{margin:0;padding:10px 14px;font-size:15px;cursor:pointer}
  .op .desc{padding:0 14px 10px;color:#6b7280;font-size:13px}
  button{background:#49cc90;color:#fff;border:0;border-radius:3px;padding:5px 12px;cursor:pointer;font-size:12px}
  pre{background:#f6f8fa;padding:10px;margin:0 14px 12px;border-radius:3px;white-space:pre-wrap;word-break:break-all;font-size:12px}
  select{padding:4px 8px;border:1px solid #d8dde3;border-radius:3px}
</style>
</head>
<body>
<div class="top"><h1>SecLab Order API <small>v1.0.0</small></h1>
  <p id="base">Swagger UI · 文档地址 __DOC__</p></div>
<div class="wrap">
  <div class="bar" id="bar">加载中…</div>
  <div id="ops"></div>
</div>
<script>
const DOC_URL = "__DOC__";
const SHOW_GROUPS = __GROUPS__;
let currentUrl = DOC_URL;

async function load(url){
  currentUrl = url;
  const r = await fetch(url);
  const doc = await r.json();
  document.getElementById('base').textContent =
    (doc.info && doc.info.title || 'API') + ' · ' + (doc.info && doc.info.version || '');
  const bar = document.getElementById('bar');
  let html = '';
  if (SHOW_GROUPS){
    const res = await (await fetch('/swagger-resources')).json();
    html += '分组：<select id="grp" onchange="load(this.value)">' +
      res.map(x => '<option value="' + x.url + '"' + (x.url===url?' selected':'') + '>' + x.name + '</option>').join('') +
      '</select> &nbsp;';
  }
  html += '共 ' + Object.keys(doc.paths||{}).length + ' 个接口 · 文档：' + url;
  bar.innerHTML = html;

  const box = document.getElementById('ops');
  box.innerHTML = '';
  for (const [p, methods] of Object.entries(doc.paths||{})){
    for (const [m, info] of Object.entries(methods)){
      const d = document.createElement('div'); d.className='op';
      const preId = 'pre_' + Math.random().toString(36).slice(2);
      d.innerHTML = '<h3><span style="background:#49cc90;color:#fff;padding:2px 7px;border-radius:3px">' +
        m.toUpperCase() + '</span> &nbsp;' + p + '</h3>' +
        '<div class="desc">' + (info.summary||'') + '</div>' +
        '<button onclick="tryit(\'' + p + '\',\'' + m.toUpperCase() + '\',\'' + preId + '\')">Try it out</button>' +
        '<pre id="' + preId + '" style="display:none"></pre>';
      box.appendChild(d);
    }
  }
}

async function tryit(path, method, id){
  const pre = document.getElementById(id);
  pre.style.display='block'; pre.textContent='请求中…';
  try{
    const r = await fetch(path, {method: method});
    pre.textContent = 'HTTP ' + r.status + '\\n' + await r.text();
  }catch(e){ pre.textContent = 'ERR ' + e; }
}
load(currentUrl);
</script>
</body></html>""".replace("__DOC__", doc_url).replace("__GROUPS__", show_groups)


class Handler(BaseHTTPRequestHandler):
    server_version = "SecLabSwagger/1.0"

    def log_message(self, fmt, *args):
        print("[%s] %s - %s" % (now_iso(), self.address_string(), fmt % args))

    def _send(self, status, body, ctype="application/json; charset=utf-8", headers=None):
        raw = body.encode("utf-8") if isinstance(body, str) else json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _json(self, status, obj, headers=None):
        self._send(status, obj, headers=headers)

    def _not_found(self, path):
        self._json(404, {
            "timestamp": now_iso(), "status": 404, "error": "Not Found",
            "message": "No handler for " + path, "path": path,
        })

    def _handle(self):
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)
        level = self.server.level
        cfg = LEVELS[level]

        swagger_paths = cfg["ui_paths"] + cfg["doc_paths"] + cfg["res_paths"]

        # L4：所有 Swagger 端点统一 401，这是「修复生效」的反向判据
        if path in swagger_paths and cfg["auth_swagger"]:
            return self._json(401, {
                "timestamp": now_iso(), "status": 401, "error": "Unauthorized",
                "message": "Swagger documentation access denied", "path": path,
            }, headers={"WWW-Authenticate": 'Basic realm="SecLab"'})

        if path in cfg["ui_paths"]:
            return self._send(200, render_ui(cfg), ctype="text/html; charset=utf-8")

        if path in cfg["doc_paths"]:
            group = query.get("group", ["default"])[0]
            return self._json(200, build_doc(level, cfg, group))

        if path in cfg["res_paths"]:
            if path.endswith("/configuration/ui"):
                return self._json(200, {
                    "deepLinking": True, "displayOperationId": False,
                    "defaultModelsExpandDepth": 1, "docExpansion": "list",
                })
            return self._json(200, build_resources(cfg))

        # 敏感业务接口：L4 加了鉴权，返回 403
        if path == cfg["flag_path"]:
            if cfg["auth_flag"]:
                return self._json(403, {
                    "timestamp": now_iso(), "status": 403, "error": "Forbidden",
                    "message": "Admin privilege required", "path": path,
                })
            return self._json(200, {
                "code": 200, "message": "ok",
                "data": {"flag": cfg["flag"], "level": level},
            })

        # 普通业务接口：每关都有，用来确认服务活着
        if path in ("/api/order/list", "/api/user/profile", "/api/health"):
            return self._json(200, {
                "code": 200, "data": [
                    {"orderId": "SO202612030001", "amount": 128.5, "status": "PAID"},
                    {"orderId": "SO202612030002", "amount": 66.0, "status": "PENDING"},
                ],
            })

        return self._not_found(path)

    do_GET = _handle
    do_POST = _handle
    do_HEAD = _handle


def make_server(level, port, host):
    srv = ThreadingHTTPServer((host, port), Handler)
    srv.level = level
    return srv


def main():
    ap = argparse.ArgumentParser(description="Swagger 未授权靶场")
    ap.add_argument("--level", type=int, choices=sorted(LEVELS))
    ap.add_argument("--port", type=int)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--all", action="store_true", help="单进程同时监听 19700~19703 四关")
    args = ap.parse_args()

    if args.all:
        servers = []
        for level in sorted(LEVELS):
            port = 19700 + level - 1
            servers.append(make_server(level, port, args.host))
            print("[*] %s  http://%s:%d/   flag=%s"
                  % (LEVELS[level]["name"], args.host, port, LEVELS[level]["flag"]), flush=True)
        for srv in servers:
            threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            for srv in servers:
                srv.shutdown()
        return

    if args.level is None or args.port is None:
        ap.error("需要 --level 和 --port（或用 --all）")

    srv = make_server(args.level, args.port, args.host)
    cfg = LEVELS[args.level]
    print("[*] %s  http://%s:%d/   flag=%s" % (cfg["name"], args.host, args.port, cfg["flag"]), flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.server_close()


if __name__ == "__main__":
    main()
