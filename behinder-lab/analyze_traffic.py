#!/usr/bin/env python3
"""冰蝎 v4 流量特征分析 + WAF 评分制验证（stdlib，零依赖）

抓一次真实的冰蝎协议通信，把各条特征单独打分，看正常请求 vs 冰蝎请求的总分差异。
特征设计原则（对齐 waf-lab 的评分制）：
  F1 body 是长 base64 块        -> 弱信号 25 分（正常 API 也可能传 base64）
  F2 body 长度是 16 字节对齐     -> 中信号 30 分（AES 分组特征）
  F3 UA 命中冰蝎默认池           -> 中信号 30 分
  F4 Accept 为冰蝎固定组合       -> 中信号 25 分
  F5 目标是 .php/.jsp 且 body 无 = 号参数结构 -> 中信号 20 分
  冰蝎请求总分 25+30+30+25+20 = 130 > 100 阈值 -> 拦截
  正常 base64 上传只有 F1(25)+F2(30)=55 < 100 -> 放行
"""
import base64
import hashlib
import json
import re
import subprocess
import urllib.request

KEY = hashlib.md5(b"rebeyond").hexdigest()[:16]
B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
UA_POOL = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/99.0.4844.74 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 11_2_3) AppleWebKit/537.36 Chrome/89.0.4389.114 Safari/537.36",
]
ACCEPT = "application/json, text/javascript, */*; q=0.01"


def enc(data):
    p = subprocess.run(["openssl", "enc", "-aes-128-ecb", "-e", "-K", KEY.encode().hex(), "-nosalt"],
                       input=data, capture_output=True, check=True)
    return base64.b64encode(p.stdout).decode()


def score_request(headers, body, target):
    """按特征打分，返回 (总分, 命中清单)"""
    hits, total = [], 0

    # F1: body 是纯 base64 且够长
    if len(body) >= 32 and B64_RE.match(body):
        hits.append("F1 base64块(+25)"); total += 25

    # F2: 解码后长度是 16 的倍数（AES 分组对齐）
    try:
        raw = base64.b64decode(body, validate=True)
        if len(raw) > 0 and len(raw) % 16 == 0:
            hits.append("F2 AES分组对齐(+30)"); total += 30
    except Exception:
        pass

    # F3: UA 命中冰蝎默认池
    if headers.get("User-Agent") in UA_POOL:
        hits.append("F3 冰蝎UA池(+30)"); total += 30

    # F4: Accept 固定组合
    if headers.get("Accept") == ACCEPT:
        hits.append("F4 冰蝎Accept(+25)"); total += 25

    # F5: 目标是可执行脚本 + body 无表单结构（不是 a=b&c=d）
    if re.search(r"\.(php|jsp|aspx?)$", target) and "=" not in body:
        hits.append("F5 脚本端点+非表单body(+20)"); total += 20

    return total, hits


def send(url, body, headers):
    req = urllib.request.Request(url, data=body.encode(), headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=10) as r:
        return r.status, r.read()


def main():
    url = "http://127.0.0.1:8921/uploads/shell.php"

    # ---- 场景 A：真实冰蝎请求 ----
    payload = b'@error_reporting(0);system("echo BHB_MARKER");'
    body = enc(payload)
    h_beh = {"User-Agent": UA_POOL[0], "Accept": ACCEPT,
             "Content-Type": "application/x-www-form-urlencoded"}
    status, resp = send(url, body, h_beh)
    t_beh, hits_beh = score_request(h_beh, body, "/uploads/shell.php")

    # ---- 场景 B：正常业务 base64 上传（对照）----
    normal_body = base64.b64encode(b"hello world, this is a normal base64 payload!").decode()
    h_norm = {"User-Agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 15_0 like Mac OS X) Safari/604.1",
              "Accept": "*/*", "Content-Type": "application/json"}
    t_norm, hits_norm = score_request(h_norm, normal_body, "/api/upload")

    print("=" * 60)
    print("场景 A · 冰蝎 v4 真实请求")
    print("=" * 60)
    print("HTTP 状态 :", status)
    print("请求体    :", body[:64], "...")
    print("响应体    :", resp.decode(errors="replace")[:80], "(加密回显)")
    print("命中特征  :")
    for h in hits_beh: print("   -", h)
    print("总分      : %d  (阈值 100 -> %s)" % (t_beh, "拦截" if t_beh >= 100 else "放行"))

    print()
    print("=" * 60)
    print("场景 B · 正常 base64 业务请求（防误报对照）")
    print("=" * 60)
    print("命中特征  :")
    for h in hits_norm: print("   -", h)
    if not hits_norm: print("   - 无")
    print("总分      : %d  (阈值 100 -> %s)" % (t_norm, "拦截" if t_norm >= 100 else "放行"))

    print()
    assert t_beh >= 100, "冰蝎请求应该被拦截"
    assert t_norm < 100, "正常请求不应被拦截"
    print("[+] 验证通过：组合特征能拦冰蝎，且不误伤正常 base64 请求")


if __name__ == "__main__":
    main()
