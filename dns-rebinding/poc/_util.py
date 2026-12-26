"""共用的小工具：UDP DNS 查询 + HTTP GET。

全部用标准库（socket / struct / urllib），换台机器也能跑，不会 ModuleNotFoundError。
DNS 直接打宿主映射的 127.0.0.1:19553，HTTP 打 127.0.0.1:19500。
"""

import json
import socket
import struct
import urllib.request
from urllib.parse import quote

DNS_HOST = "127.0.0.1"
DNS_PORT = 19553
WEB = "http://127.0.0.1:19500"


def encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode("ascii")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def skip_name(data: bytes, offset: int) -> int:
    while offset < len(data):
        length = data[offset]
        if length == 0:
            return offset + 1
        if length & 0xC0 == 0xC0:
            return offset + 2
        offset += 1 + length
    return offset


def dns_query(name: str, qtype: int = 1) -> dict:
    """发一次 DNS 查询，返回 {'name','type','rdata','ttl','raw'}。

    qtype: 1=A, 16=TXT。响应里的 NAME 可能是指针，用 skip_name 跳过。
    """
    # 12 字节头：ID / FLAGS / QD / AN / NS / AR，六个字段一个都不能少。
    # 之前少写 ARCOUNT 导致服务端从第 12 字节解析 QNAME 时错位 → 超时。
    header = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    query = header + encode_name(name) + struct.pack("!HH", qtype, 1)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(3)
    try:
        sock.sendto(query, (DNS_HOST, DNS_PORT))
        data, _ = sock.recvfrom(2048)
    finally:
        sock.close()

    header = data[:12]
    ancount = struct.unpack("!H", header[6:8])[0]
    offset = skip_name(data, 12) + 4  # 跳过 QNAME + QTYPE/QCLASS

    answers = []
    for _ in range(ancount):
        offset = skip_name(data, offset)
        rtype, rclass = struct.unpack("!HH", data[offset:offset + 4])
        ttl = struct.unpack("!I", data[offset + 4:offset + 8])[0]
        rdlen = struct.unpack("!H", data[offset + 8:offset + 10])[0]
        rdata = data[offset + 10:offset + 10 + rdlen]
        if rtype == 1 and rdlen == 4:
            rendered = socket.inet_ntoa(rdata)
        elif rtype == 16:
            # TXT RDATA = 一个或多个 [长度][字符串] 段，只读一次长度再取对应字节。
            # 之前把每个字节都当长度前缀，拼出了重复串。
            chunks = []
            p = offset + 10
            end = p + rdlen
            while p < end:
                seg_len = data[p]
                p += 1
                chunks.append(data[p:p + seg_len])
                p += seg_len
            rendered = b"".join(chunks).decode("ascii", "replace")
        else:
            rendered = rdata.hex()
        answers.append({"type": rtype, "ttl": ttl, "rdata": rendered})
        offset += 10 + rdlen

    return {
        "name": name,
        "qtype": qtype,
        "answers": answers,
        "rdata": answers[0]["rdata"] if answers else None,
        "ttl": answers[0]["ttl"] if answers else None,
    }


def get(path: str, **params) -> tuple:
    """HTTP GET，返回 (status, parsed_json)。"""
    if params:
        path += "?" + "&".join(f"{k}={quote(str(v), safe='')}" for k, v in params.items())
    req = urllib.request.Request(WEB + path, headers={"User-Agent": "dns-rebind-poc/1.0"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=8) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def show(label: str, obj):
    print(f"\n=== {label} ===")
    print(json.dumps(obj, ensure_ascii=False, indent=2))
