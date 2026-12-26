"""HTTP 小工具：stdlib 实现，换机器不用装包。"""

import json
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:19510"


def req(method: str, path: str, body=None) -> tuple:
    data = None
    headers = {"User-Agent": "pp-poc/1.0"}
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    r = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(r, timeout=6) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def get(path):
    return req("GET", path)


def post(path, body):
    return req("POST", path, body)


def show(label, obj):
    print(f"\n=== {label} ===")
    print(json.dumps(obj, ensure_ascii=False, indent=2))
