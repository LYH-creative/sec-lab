"""
静态混淆实验的构建与度量脚本（纯标准库，调用本机 Go 工具链）。

一次跑完七个变体：
    baseline          明文源码，默认编译
    stripped          明文源码 + -trimpath -ldflags="-s -w"
    xorstr            字符串异或源码（key 0x5A），默认编译
    xorstr_stripped   字符串异或源码 + -trimpath -ldflags="-s -w"
    packed_xor        xorstr_stripped 整文件 XOR 0x3C（与源码 key 不同，避免抵消；不可执行）
    packed_gzip       xorstr_stripped 经 gzip -9 压缩（压缩壳形态；不可执行）
    loader            go:embed gzip payload，运行期解压写临时文件再执行（stripped）

每个变体测：文件大小、香农熵、strings 特征命中、nm 符号数（区分定义符号与动态导入桩）、
是否 Mach-O、构建路径泄露；再用 detector.py 的简化打分器打分，结果落盘 evidence/。

两个实验里被"打脸"的点写进了 练习手册.md 的认知纠错：
    1) 打包 key 若和源码字符串异或 key 相同，两次 XOR 抵消，打包文件反而还原明文；
    2) 单字节 XOR 是字节值的置换，不改变字节频率分布，所以熵不变（不是加密/压缩）。

用法：
    cd /Users/liyuhang/代码库/靶场/evasion-lab
    /Users/liyuhang/.local/bin/python3.12 build.py

边界：变体全是纯打印的良性演示程序（不联网、不执行命令、不写持久化），
      只用于静态特征对比；不针对任何杀软做对抗。
"""

import datetime
import gzip
import json
import os
import platform
import shutil
import subprocess

import detector

ROOT = os.path.dirname(os.path.abspath(__file__))
BUILD = os.path.join(ROOT, "build")
EVID = os.path.join(ROOT, "evidence")
SRC_XOR_KEY = 0x5A
PACK_XOR_KEY = 0x3C

VARIANTS = [
    ("baseline", "明文源码，默认编译", "build/baseline",
     "go build -o build/baseline ./src/beacon.go"),
    ("stripped", "明文源码 + -trimpath -ldflags '-s -w'", "build/stripped",
     "go build -trimpath -ldflags '-s -w' -o build/stripped ./src/beacon.go"),
    ("xorstr", "字符串异或源码，默认编译", "build/xorstr",
     "go build -o build/xorstr ./src/beacon_xor.go"),
    ("xorstr_stripped", "字符串异或源码 + -trimpath -ldflags '-s -w'", "build/xorstr_stripped",
     "go build -trimpath -ldflags '-s -w' -o build/xorstr_stripped ./src/beacon_xor.go"),
    ("packed_xor", "整文件 XOR 0x%02X（与源码 key 0x%02X 不同；不可执行）" % (PACK_XOR_KEY, SRC_XOR_KEY),
     "build/packed_xor.bin", "python: bytes ^ 0x%02X（全文件）" % PACK_XOR_KEY),
    ("packed_gzip", "gzip -9 压缩整文件（压缩壳形态；不可执行）", "build/packed_gzip.gz",
     "python: gzip.compress(raw, compresslevel=9, mtime=0)"),
    ("loader", "go:embed gzip payload 的 loader（运行期解压再执行；stripped）", "build/loader",
     "go build -trimpath -ldflags '-s -w' -o build/loader ./loader"),
]


def find_go():
    go = shutil.which("go") or "/Users/liyuhang/sdk/go/bin/go"
    if not os.path.exists(go):
        raise SystemExit("找不到 go 工具链（PATH 或 /Users/liyuhang/sdk/go/bin/go）")
    return go


def run(cmd, env=None):
    print("+", " ".join(cmd))
    subprocess.run(cmd, cwd=ROOT, env=env, check=True)


def build_all(go):
    os.makedirs(BUILD, exist_ok=True)
    os.makedirs(EVID, exist_ok=True)
    env = dict(os.environ, CGO_ENABLED="0")

    run([go, "build", "-o", "build/baseline", "./src/beacon.go"], env=env)
    run([go, "build", "-trimpath", "-ldflags", "-s -w", "-o", "build/stripped",
         "./src/beacon.go"], env=env)
    run([go, "build", "-o", "build/xorstr", "./src/beacon_xor.go"], env=env)
    run([go, "build", "-trimpath", "-ldflags", "-s -w", "-o", "build/xorstr_stripped",
         "./src/beacon_xor.go"], env=env)

    with open(os.path.join(BUILD, "xorstr_stripped"), "rb") as fh:
        raw = fh.read()

    packed = bytes(b ^ PACK_XOR_KEY for b in raw)
    with open(os.path.join(BUILD, "packed_xor.bin"), "wb") as fh:
        fh.write(packed)

    gz = gzip.compress(raw, compresslevel=9, mtime=0)
    with open(os.path.join(BUILD, "packed_gzip.gz"), "wb") as fh:
        fh.write(gz)

    stale = os.path.join(ROOT, "loader", "payload_xored.bin")
    if os.path.exists(stale):
        os.remove(stale)
    with open(os.path.join(ROOT, "loader", "payload_gz.bin"), "wb") as fh:
        fh.write(gz)

    run([go, "build", "-trimpath", "-ldflags", "-s -w", "-o", "build/loader", "./loader"], env=env)


def run_check(rel_bin):
    """跑一下可执行变体，确认混淆前后行为一致（loader 会临时解码再 exec）。"""
    path = os.path.join(ROOT, rel_bin)
    if not os.access(path, os.X_OK):
        return {"executable": False, "output": ""}
    try:
        out = subprocess.run([path], capture_output=True, text=True, timeout=60, cwd=ROOT)
        return {"executable": True, "returncode": out.returncode,
                "output": (out.stdout + out.stderr).strip()}
    except Exception as exc:
        return {"executable": True, "error": "%s: %s" % (type(exc).__name__, exc), "output": ""}


def main():
    go = find_go()
    build_all(go)

    variants = []
    for name, desc, rel_bin, how in VARIANTS:
        m = detector.measure(os.path.join(ROOT, rel_bin))
        m["path"] = rel_bin
        variants.append({
            "name": name,
            "description": desc,
            "how": how,
            "measure": m,
            "score": detector.score(m),
            "run": run_check(rel_bin),
        })

    report = {
        "meta": {
            "generated_at": datetime.datetime.now().isoformat(timespec="seconds"),
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "go_version": subprocess.run([go, "version"], capture_output=True, text=True).stdout.strip(),
            "src_xor_key": SRC_XOR_KEY,
            "pack_xor_key": PACK_XOR_KEY,
            "threshold": detector.THRESHOLD,
            "feature_words": detector.FEATURE_WORDS,
            "note": "简化静态检测器是教学模型，不是真实杀软/EDR 的判定",
        },
        "variants": variants,
    }

    with open(os.path.join(EVID, "evasion_report.json"), "w", encoding="utf-8") as fh:
        json.dump(report, fh, ensure_ascii=False, indent=2)

    lines = [
        "静态混淆实验（编译选项 / 字符串异或 / 加壳）",
        "时间: %s | %s | %s" % (report["meta"]["generated_at"],
                               report["meta"]["python_version"],
                               report["meta"]["platform"]),
        "Go: %s | 源码异或 key: 0x%02x | 整包 XOR key: 0x%02x | 检测阈值: %d" % (
            report["meta"]["go_version"], SRC_XOR_KEY, PACK_XOR_KEY, detector.THRESHOLD),
        "",
        "变体              大小(字节)    熵   特征   符号(定/U)  Mach-O  路径泄露  分数        运行",
        "-" * 108,
    ]
    for v in variants:
        m, s = v["measure"], v["score"]
        run_ok = "ok" if v["run"].get("returncode") == 0 else str(v["run"].get("error", "n/a"))
        lines.append("%-16s %9d  %.2f  %d/%d  %4d/%-4d  %-6s  %-6s   %3d%-7s  %s" % (
            v["name"], m["size"], m["entropy"], m["feature_hit_count"],
            len(detector.FEATURE_WORDS), m["symbol_count"], m["undef_symbol_count"],
            "yes" if m["is_macho"] else "no",
            "leak" if m["build_path_leak"] else "-",
            s["score"], "(ALERT)" if s["alert"] else "", run_ok))
    with open(os.path.join(EVID, "evasion_report.txt"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")

    print()
    print("\n".join(lines))


if __name__ == "__main__":
    main()
