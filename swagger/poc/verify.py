#!/usr/bin/env python3
"""一键跑完 L1~L4，打印结果表。全部零依赖。

    python3 swagger/poc/verify.py

退出码：4 关全过为 0，否则为失败关数。
"""

import importlib
import sys

MODULES = [
    ("01_discover", "L1 默认暴露"),
    ("02_groups", "L2 隐藏分组"),
    ("03_altpath", "L3 非标准路径"),
    ("04_hardened", "L4 修复对照"),
]


def main():
    print("=" * 68)
    print(" SecLab · Swagger 未授权靶场验证（4 关）")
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
