"""一键回归：把六关全部跑一遍，汇总 flag 和通过情况

先调用 setup.sh 清掉上一轮的 shell.cpt，再依次执行 01~06。
全部用 Python 标准库，子进程只调 python3 和 bash。

跑法：python3 verify.py
"""

import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

SCRIPTS = [
    ("01_probe.py",     "L1  表达式探测"),
    ("02_file_read.py", "L1  内置函数读文件"),
    ("03_rce.py",       "L2  Java.type RCE"),
    ("04_bypass.py",    "L3  黑名单绕过"),
    ("05_sql_chain.py", "L4  VACUUM INTO 写 shell"),
    ("06_patched.py",   "L5  修复对照"),
]


def main():
    print("=== 帆软模板注入靶场 · 一键回归 ===\n")

    r = subprocess.run(["bash", os.path.join(ROOT, "setup.sh")],
                       cwd=ROOT, capture_output=True, text=True)
    if r.returncode != 0:
        print("[-] setup.sh 失败：\n%s%s" % (r.stdout, r.stderr), file=sys.stderr)
        return 1

    failed = []
    flags = []
    for script, title in SCRIPTS:
        print("\n" + "=" * 60)
        print("  " + title + "   (" + script + ")")
        print("=" * 60)
        r = subprocess.run([sys.executable, script], cwd=HERE,
                           capture_output=True, text=True)
        print(r.stdout, end="")
        if r.stderr:
            print(r.stderr, end="", file=sys.stderr)
        if r.returncode != 0:
            failed.append(title)
        for line in r.stdout.splitlines():
            if "flag:" in line.lower() and "FLAG{" in line:
                flags.append(line.strip())

    print("\n" + "=" * 60)
    print("  汇总")
    print("=" * 60)
    for f in flags:
        print("  " + f)
    if failed:
        print("\n[-] 未通过：%s" % ", ".join(failed), file=sys.stderr)
        return 1
    print("\n[+] 六关全部通过。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
