"""L5 · 修复对照：能力收窄比黑名单有效

patched 服务做了三件事，都是"从能力层面删掉"，而不是"从字符层面拦截"：

    1) Nashorn ClassFilter：脚本只能通过 Java.type 访问一张小类白名单，
       java.lang.Runtime 根本不会被交给脚本
    2) FILE() 内置函数直接禁用（它是注册进引擎的对象，ClassFilter 管不到）
    3) SQL() 只读：只放行 SELECT，VACUUM INTO / UPDATE 一概拒绝

这个脚本验证四件事：
    - 正常报表功能仍然可用（7*7 还是 49）
    - FILE() 读不到 flag
    - Java.type 拿不到 Runtime
    - SQL 写文件被拒

跑法：python3 06_patched.py
"""

import sys

from _util import PATCHED, VULN, cell, find_flag, js_exec, report, sql

checks = []


def check(name, ok, detail):
    checks.append((name, ok, detail))
    print("  [%s] %s" % ("+" if ok else "-", name))
    print("         %s" % detail)


def main():
    print("L5 · 修复对照（目标：注入不再成立，业务照常运行）\n")

    # 1) 正常功能
    v = cell(report(PATCHED, "7*7").get("rendered", ""))
    check("正常算术表达式仍然工作", "49" in v, "单元格=%s" % v)

    # 2) FILE() 被禁用
    v = cell(report(PATCHED, 'FILE("/flag_l4")').get("rendered", ""))
    check("FILE() 读文件被禁用", find_flag(v) is None, "单元格=%s" % v)

    # 3) Java.type 被 ClassFilter 挡住
    v = cell(report(PATCHED, js_exec("cat /flag_l4")).get("rendered", ""))
    check("Java.type(Runtime) 被类白名单挡住",
          find_flag(v) is None, "单元格=%s" % v[:120])

    # 4) SQL 只读
    v = cell(sql("VACUUM INTO '/app/webroot/patched-shell.cpt'",
                 base=PATCHED).get("rendered", ""))
    check("SQL 写文件被拒绝", "read-only" in v, "单元格=%s" % v)

    failed = [n for n, ok, _ in checks if not ok]
    if failed:
        print("\n[-] 有 %d 项没通过：%s" % (len(failed), ", ".join(failed)),
              file=sys.stderr)
        return 1

    print("\n[+] L5 全部通过：修复版的注入面被真正收窄，不是靠关键字碰运气。")
    print("    对照：同样的 payload 打 vuln 服务（%s）依然有效。\n" % VULN)
    return 0


if __name__ == "__main__":
    sys.exit(main())
