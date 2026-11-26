"""一键回归：依次跑全部关卡，四个 flag + 修复对照全过才算通过。

跑法：python3 verify.py
"""

import subprocess
import sys
from pathlib import Path

STEPS = [
    ("L1  插值探测", "01_probe.py"),
    ("L1  读文件", "01b_file_read.py"),
    ("L2  ?new Execute RCE", "02_rce.py"),
    ("L3  黑名单绕过", "03_bypass.py"),
    ("L4  落地 shell", "04_persist.py"),
    ("L5  修复对照", "05_patched.py"),
]


def main():
    print("=== FreeMarker 模板注入靶场 · 一键回归 ===\n")
    here = Path(__file__).resolve().parent
    failed = []

    for label, script in STEPS:
        print("\n" + "=" * 60)
        print("  %s  (%s)" % (label, script))
        print("=" * 60)
        p = subprocess.run(
            [sys.executable, str(here / script)],
            capture_output=True, text=True
        )
        print(p.stdout, end="")
        if p.stderr:
            print(p.stderr, end="")
        if p.returncode != 0:
            failed.append(label)

    print("\n" + "=" * 60)
    print("  汇总")
    print("=" * 60)
    if failed:
        for f in failed:
            print("  [-] 失败: %s" % f)
        return 1

    print("  [+] 全部通过：L1 探测、L2 RCE、L3 绕过、L4 持久化、L5 修复对照。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
