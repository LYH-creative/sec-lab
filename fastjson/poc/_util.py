"""Fastjson 靶场 PoC 公共工具 —— Python 标准库，零第三方依赖。

所有关卡共用三个动作：
  1. post_json(port, payload)  把 JSON 发给目标端口的 /parse
  2. get_events()              从 attacker 拉事件（判题依据）
  3. reset()                   清空事件（每关开始前）

判题不依赖目标的 HTTP 响应：fastjson 把异常包装后照常返回 200，
而 JNDI lookup 在响应生成之前就已经发生了。真正的证据在 attacker
的事件里 —— 这也正是这一课要建立的直觉。
"""

import json
import time
import urllib.error
import urllib.request

ATTACKER = "http://127.0.0.1:19609"


def post_json(port, payload, path="/parse", timeout=15):
    """把 payload 以 raw JSON body 发给目标，返回响应文本。"""
    data = payload.encode("utf-8") if isinstance(payload, str) \
        else json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        "http://127.0.0.1:%d%s" % (port, path),
        data=data,
        headers={"Content-Type": "application/json; charset=utf-8"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.read().decode("utf-8", "replace")
    except Exception as e:
        return "<network error: %s>" % e


def get_events():
    try:
        with urllib.request.urlopen(ATTACKER + "/events", timeout=5) as r:
            return json.loads(r.read().decode("utf-8"))
    except Exception:
        return []


def reset():
    try:
        urllib.request.urlopen(ATTACKER + "/reset", timeout=5).read()
    except Exception:
        pass


def wait_events(pred, timeout=8, interval=0.3):
    """轮询事件列表直到 pred(events) 为真，返回 (是否满足, 最近一次事件快照)。"""
    deadline = time.time() + timeout
    snap = []
    while time.time() < deadline:
        snap = get_events()
        if pred(snap):
            return True, snap
        time.sleep(interval)
    return False, snap


def kinds(events):
    return [e.get("kind") for e in events]


def has_search(events, base_contains=None):
    """events 里有没有 LDAP SearchRequest，可选按 base DN 关键字过滤。"""
    for e in events:
        if e.get("kind") == "ldap_search":
            if base_contains is None or base_contains.lower() in str(e.get("base", "")).lower():
                return True
    return False


def has_collect(events, text_contains=None):
    """events 里有没有恶意类回传的 flag。"""
    for e in events:
        if e.get("kind") == "collect":
            if text_contains is None or text_contains in str(e.get("body", "")):
                return True
    return False


def result(level, ok, detail):
    """统一输出一行判题结果，verify.py 也读它。"""
    mark = "PASS" if ok else "FAIL"
    print("[%s] %-28s %s" % (mark, level, detail))
    return ok
