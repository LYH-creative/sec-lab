"""
简化静态检测器：不跑任何杀软，只看二进制文件层面的四个维度。

    strings 特征命中 : 明文里还有没有 beacon 特征串
    symbol_count     : nm 还能看到多少符号
    entropy          : 全文件香农熵（加壳/整体加密会让它变高）
    is_macho         : 文件还是不是一个合法 Mach-O（壳会把头部破坏掉）

打分是教学简化模型（阈值 50），不是真实 EDR/AV 的检出率。

为什么用 Python 自己扫 strings 而不是调 /usr/bin/strings：
    指标要可复现、跨平台一致；`strings` 不同实现的默认最小长度/编码可能不同，
    这里固定"连续 4 个以上可打印 ASCII 字节"的口径。
"""
import math
import re
import subprocess

FEATURE_WORDS = [
    "BEACON-7f3a9c",
    "c2.evasion-lab.example",
    "/beacon/checkin",
    "EvasionLabBeacon",
    "MAGIC-MARKER-STATIC-DETECTION",
]
THRESHOLD = 50
MACHO_MAGICS = (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce")


def extract_strings(data, min_len=4):
    """提取长度 >= min_len 的可打印 ASCII 串（与 GNU strings 默认口径一致）。"""
    return re.findall(b"[\x20-\x7e]{%d,}" % min_len, data)


def entropy(data):
    """全文件香农熵：0~8，越高越接近随机/加密数据。"""
    if not data:
        return 0.0
    counts = {}
    for b in data:
        counts[b] = counts.get(b, 0) + 1
    total = len(data)
    ent = 0.0
    for c in counts.values():
        p = c / total
        ent -= p * math.log2(p)
    return round(ent, 4)


def count_symbols(path):
    """返回 (defined, undefined) 符号数；-s -w 后 defined=0，只剩动态导入桩（U）。"""
    try:
        out = subprocess.run(["nm", path], capture_output=True, text=True, timeout=30)
    except Exception:
        return -1, -1
    if "no symbols" in (out.stderr + out.stdout).lower():
        return 0, 0
    defined = undefined = 0
    for line in out.stdout.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        if parts[0] == "U":
            undefined += 1
        else:
            defined += 1
    return defined, undefined


def is_macho(data):
    """看头四个字节是不是 Mach-O 魔数（壳/整文件 XOR 会破坏它）。"""
    return data[:4] in MACHO_MAGICS


def measure(path):
    """收集一个文件的全套静态指标。"""
    with open(path, "rb") as fh:
        data = fh.read()
    strs = extract_strings(data)
    joined = b"\n".join(strs)
    hits = [w for w in FEATURE_WORDS if w.encode() in joined]
    macho = is_macho(data)
    defined, undefined = count_symbols(path) if macho else (0, 0)
    return {
        "path": path,
        "size": len(data),
        "entropy": entropy(data),
        "is_macho": macho,
        "symbol_count": defined,
        "undef_symbol_count": undefined,
        "strings_total": len(strs),
        "feature_hits": hits,
        "feature_hit_count": len(hits),
        "build_path_leak": b"/Users/liyuhang" in data,
    }


def score(m):
    """按静态特征打分：命中越多/熵越高/格式越破，越可疑。"""
    rules = [
        ("feature_hit_each_20", m["feature_hit_count"] * 20, "字符串命中 %d 个特征词" % m["feature_hit_count"]),
        ("symbols_present_15", 15 if m["symbol_count"] > 0 else 0, "符号表仍在（nm=%d）" % m["symbol_count"]),
        ("build_path_leak_10", 10 if m["build_path_leak"] else 0, "构建路径泄露"),
        ("high_entropy_30", 30 if m["entropy"] >= 7.2 else 0, "高熵（可能加密/加壳）"),
        ("not_macho_25", 25 if not m["is_macho"] else 0, "不是合法 Mach-O 格式"),
    ]
    total = sum(p for _, p, _ in rules)
    return {
        "score": total,
        "alert": total >= THRESHOLD,
        "rules": [{"rule": n, "points": p, "note": note} for n, p, note in rules if p],
    }
