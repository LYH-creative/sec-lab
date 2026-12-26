"""
一键自检：核对 evidence/evasion_report.json 的关键结论是否成立。

用法：
    cd /Users/liyuhang/代码库/靶场/evasion-lab
    /Users/liyuhang/.local/bin/python3.12 verify.py
    /Users/liyuhang/.local/bin/python3.12 verify.py --rerun   # 重新构建再校验

断言只写"关系"不写死具体字节数（换 Go 版本/平台大小会变）：
    - 基线：5 个特征串全命中、有符号、有构建路径、静态分告警
    - 去符号：特征还在、定义符号归零、路径消失、体积变小
    - 字符串异或：特征命中 0、符号仍在
    - 异或+去符号：特征 0、定义符号 0、静态分 0
    - 整包 XOR：特征 0、熵与未打包前相同（单字节 XOR 不改变熵）、不再是 Mach-O
    - gzip 压缩包：特征 0、熵明显上升、体积明显变小、非 Mach-O、静态分重新告警
    - loader：特征 0、仍是合法 Mach-O、可运行且运行输出含明文特征串（解包后行为一致）
"""
import json
import os
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
REPORT_PATH = os.path.join(BASE_DIR, "evidence", "evasion_report.json")


def check(variants):
    v = {x["name"]: x for x in variants}
    b, s = v["baseline"], v["stripped"]
    x, xs = v["xorstr"], v["xorstr_stripped"]
    px, pg, ld = v["packed_xor"], v["packed_gzip"], v["loader"]

    checks = [
        ("baseline 命中全部 5 个明文特征", b["measure"]["feature_hit_count"] == 5),
        ("baseline 保留定义符号且有构建路径",
         b["measure"]["symbol_count"] > 0 and b["measure"]["build_path_leak"]),
        ("baseline 静态分告警", b["score"]["alert"] is True),
        ("stripped 特征仍全命中（去符号不去字符串）", s["measure"]["feature_hit_count"] == 5),
        ("stripped 定义符号归零、构建路径消失",
         s["measure"]["symbol_count"] == 0 and not s["measure"]["build_path_leak"]),
        ("stripped 体积明显小于 baseline", s["measure"]["size"] < b["measure"]["size"]),
        ("stripped 仍被静态分告警", s["score"]["alert"] is True),
        ("xorstr 明文特征全消失、符号仍在",
         x["measure"]["feature_hit_count"] == 0 and x["measure"]["symbol_count"] > 0),
        ("xorstr_stripped 特征 0、定义符号 0、静态分 0",
         xs["measure"]["feature_hit_count"] == 0 and xs["measure"]["symbol_count"] == 0
         and xs["score"]["score"] == 0),
        ("packed_xor 特征 0 且不再是 Mach-O",
         px["measure"]["feature_hit_count"] == 0 and not px["measure"]["is_macho"]),
        ("packed_xor 熵与原可执行文件相同（单字节 XOR 不改熵）",
         abs(px["measure"]["entropy"] - xs["measure"]["entropy"]) < 0.01),
        ("packed_xor 不可执行（无 stub）", px["run"].get("executable") is False),
        ("packed_gzip 特征 0、非 Mach-O", pg["measure"]["feature_hit_count"] == 0
         and not pg["measure"]["is_macho"]),
        ("packed_gzip 熵上升 >1 且体积 < 原文件一半",
         pg["measure"]["entropy"] > xs["measure"]["entropy"] + 1.0
         and pg["measure"]["size"] < xs["measure"]["size"] / 2),
        ("packed_gzip 高熵+非标准格式触发告警", pg["score"]["alert"] is True),
        ("loader 特征 0、仍是合法 Mach-O、静态分 0",
         ld["measure"]["feature_hit_count"] == 0 and ld["measure"]["is_macho"]
         and ld["score"]["score"] == 0),
        ("loader 可运行且输出来自被解包 payload",
         ld["run"].get("returncode") == 0 and "BEACON-7f3a9c-heartbeat" in ld["run"].get("output", "")),
        ("baseline 与 xorstr_stripped 运行输出一致",
         b["run"].get("output") == xs["run"].get("output")),
    ]
    for name, ok in checks:
        print(("  [OK]   " if ok else "  [FAIL] ") + name)
    passed = sum(1 for _, ok in checks if ok)
    return passed, len(checks)


def main():
    if "--rerun" in sys.argv:
        import build
        build.main()
    with open(REPORT_PATH, "r", encoding="utf-8") as fh:
        report = json.load(fh)
    passed, total = check(report["variants"])
    print("\n自检结果: %d/%d 通过" % (passed, total))
    sys.exit(0 if passed == total else 1)


if __name__ == "__main__":
    main()
