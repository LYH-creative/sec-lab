"""L1 · 表达式插值探测（19180）

FreeMarker 模板里 ${...} 会被求值。我们把用户输入直接拼进模板源码，
所以传 ${7*7} 就会算出 49——这是判断「输入是否进入模板源码」的第一步。
这一步没有任何副作用，纯算术。

跑法：python3 01_probe.py
"""

from _util import VULN, find_flag, render


def main():
    print("L1 · FreeMarker 模板插值探测\n")
    tpl = "${7*7}"
    print("  模板参数: %s" % tpl)
    r = render(VULN, tpl)
    print("  rendered: %s" % r["rendered"].strip())

    if "49" not in r["rendered"]:
        print("[-] 没算出 49，${...} 没有被求值。")
        return 1

    print("\n[+] ${7*7} 算出 49，模板源码被求值了。")
    print("    这就是 SSTI 的入口；接下来能塞什么，取决于引擎给了什么能力。\n")
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
