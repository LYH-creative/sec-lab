#!/usr/bin/env python3
"""一键跑完 L1~L4，打印结果表。全部零依赖。

    python3 fastjson/poc/verify.py

退出码：4 关全过为 0，否则为失败关数。
"""

import importlib
import sys

MODULES = [
    ("01_probe", "L1 探测 / 1.2.24"),
    ("02_rce", "L2 完整 RCE / 1.2.24"),
    ("03_bypass", "L3 autoType 绕过 / 1.2.47"),
    ("04_hardened", "L4 修复对照 / 1.2.83"),
]


def main():
    print("=" * 68)
    print(" SecLab · Fastjson 靶场验证（4 关）")
    print("=" * 68)
    failed = 0
    for mod_name, title in MODULES:
        try:
            mod = importlib.import_module(mod_name)
            if not mod.run():
                failed += 1
        except Exception as e:
            print("[FAIL] %-28s 脚本异常: %s" % (title, e))
            failed += 1
    print("-" * 68)
    print("结果：%d/4 通过" % (4 - failed))
    return failed


if __name__ == "__main__":
    sys.exit(main())
