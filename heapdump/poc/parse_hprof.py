#!/usr/bin/env python3
# =============================================================================
#  HPROF 字符串提取器（纯标准库，零依赖）
# =============================================================================
#  为什么不能只靠 strings？
#    Java 8 的 String 内部是 char[]，每字符 2 字节 UTF-16。GNU strings 按单字节
#    ASCII 扫，flag 变成 f\x00l\x00a\x00g...；macOS 自带 strings 没有 -el 选项。
#
#  HPROF 结构：
#    头 "JAVA PROFILE 1.0.2\0" + u4 idSize + u8 timestamp
#    顶层记录：u1 tag + u4 time + u4 len + body
#      tag 0x01 STRING_IN_UTF8      常量/类名（modified UTF-8）
#      tag 0x1c HEAP_DUMP_SEGMENT   对象都在这里（一个很大的 body）
#    段内子记录 0x23 PRIMITIVE_ARRAY_DUMP：
#      tag(1) + id(idSize) + serial(4) + count(4) + type(1) + data
#      type=5 表示 char[]，即 String.value，UTF-16BE
#
#  用法: python3 parse_hprof.py <heapdump.hprof> [关键字]
# =============================================================================
import re
import struct
import sys


def parse(path):
    data = open(path, "rb").read()
    end = data.index(b"\x00")
    fmt = data[:end].decode("ascii", "replace")
    pos = end + 1
    id_size = struct.unpack_from(">I", data, pos)[0]
    pos += 12

    utf8s, chars = [], []
    segments = 0

    while pos + 9 <= len(data):
        tag = data[pos]
        length = struct.unpack_from(">I", data, pos + 5)[0]
        body = data[pos + 9:pos + 9 + length]
        pos += 9 + length
        if len(body) < length:
            break

        if tag == 0x01 and len(body) >= id_size:
            utf8s.append(body[id_size:].decode("utf-8", "replace"))

        elif tag == 0x1c:
            segments += 1
            q = 0
            n = len(body)
            while q + 1 < n:
                if body[q] != 0x23:          # 找 PRIMITIVE_ARRAY_DUMP
                    q += 1
                    continue
                r = q + 1 + id_size + 4      # 跳 tag + id + serial
                if r + 5 > n:
                    break
                count = struct.unpack_from(">I", body, r)[0]
                tc = body[r + 4]
                if tc != 5 or count == 0 or count > 200000:   # 非 char[] 或长度异常
                    q += 1
                    continue
                raw = body[r + 5:r + 5 + count * 2]
                if len(raw) == count * 2:
                    chars.append(raw.decode("utf-16-be", "replace"))
                    q = r + 5 + count * 2
                else:
                    q += 1

    return fmt, id_size, utf8s, chars, segments


def main():
    if len(sys.argv) < 2:
        print("用法: python3 parse_hprof.py <heapdump.hprof> [关键字]")
        sys.exit(1)
    path = sys.argv[1]
    kw = sys.argv[2] if len(sys.argv) > 2 else "flag{"

    fmt, id_size, utf8s, chars, segs = parse(path)
    print(f"[*] HPROF: {fmt}  idSize={id_size}  段={segs}")
    print(f"[*] UTF8 字符串={len(utf8s)}  char[]={len(chars)}")

    hits = set()
    for s in utf8s + chars:
        if kw in s:
            for m in re.findall(r"flag\{[^}]*\}", s):
                hits.add(m)
            hits.add(s[:200])
    print(f"[*] 命中 {len(hits)} 条：")
    for h in sorted(hits):
        print("   ", h)


if __name__ == "__main__":
    main()
