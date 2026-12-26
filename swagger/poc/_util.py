"""零依赖 HTTP 工具 + flag 递归提取。各关脚本共用。"""

import json
import urllib.error
import urllib.request

HOST = "127.0.0.1"


def req(port, path, method="GET"):
    """返回 (status, body_text)。HTTPError 也当作正常响应读回来。"""
    url = "http://%s:%d%s" % (HOST, port, path)
    r = urllib.request.Request(url, method=method)
    try:
        with urllib.request.urlopen(r, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def req_json(port, path, method="GET"):
    status, body = req(port, path, method)
    try:
        return status, json.loads(body)
    except (ValueError, TypeError):
        return status, body


def find_flag(obj):
    """从任意嵌套 dict/list 里找出 SECLAB{...} 字符串。"""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == "flag" and isinstance(v, str) and v.startswith("SECLAB{"):
                return v
            got = find_flag(v)
            if got:
                return got
    elif isinstance(obj, list):
        for item in obj:
            got = find_flag(item)
            if got:
                return got
    elif isinstance(obj, str) and obj.startswith("SECLAB{") and obj.endswith("}"):
        return obj
    return None


def check(label, cond, detail=""):
    mark = "ok  " if cond else "FAIL"
    print("  [%s] %-46s %s" % (mark, label, detail))
    return bool(cond)
