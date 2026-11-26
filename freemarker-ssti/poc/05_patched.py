"""L5 · 修复对照（19182）

patched 模式从「能力层」删掉危险面，而不是删字符：

  - newBuiltinClassResolver = ALLOWS_NOTHING_RESOLVER
    ?new 实例化任何类都抛异常，Execute 根本拿不到
  - setAPIBuiltinEnabled(false)
    关掉 ?api，堵住从已有对象反向拿 Java 类的路

注意它不碰模板语法本身：${7*7} 照常算出 49，业务不受影响。
对照 L3 的黑名单：那关是「删字符」，这关是「删能力」——
同样的 payload 打过来，L5 全部失效。

跑法：python3 05_patched.py
"""

import sys

from _util import PATCHED, VULN, exec_ftl, find_flag, render


def main():
    print("L5 · 修复对照（目标：注入面收窄，业务照常）\n")
    ok = True

    # 正常业务：算术照常
    r = render(PATCHED, "${7*7}")
    print("  [1/4] 正常算术表达式")
    print("         单元格=%s" % r["rendered"].strip())
    if "49" not in r["rendered"]:
        print("      [-] 业务被误伤了！")
        ok = False
    else:
        print("      [+] 业务正常")

    # ?new Execute 被挡
    r = render(PATCHED, exec_ftl('"cat /flag_l2"'))
    print("  [2/4] ?new Execute RCE")
    print("         单元格=%s" % r["rendered"].strip()[:120])
    if find_flag(r["rendered"]) or "ERR" not in r["rendered"]:
        print("      [-] 没挡住！")
        ok = False
    else:
        print("      [+] 被 ALLOWS_NOTHING_RESOLVER 挡住")

    # 拼接绕过也挡（patched 不靠黑名单，同样的拼接语法照样被 resolver 拒）
    tpl = ('<#assign cn="freemarker" + ".template." + "utility." + "Exe" + "cute">'
           '<#assign ex=cn?new()>${ex("id")}')
    r = render(PATCHED, tpl)
    print("  [3/4] 字符串拼接绕过")
    print("         单元格=%s" % r["rendered"].strip()[:120])
    if r["rendered"].strip() and "ERR" not in r["rendered"]:
        print("      [-] 没挡住！")
        ok = False
    else:
        print("      [+] 同样被挡（因为挡的是能力，不是字符）")

    # ?api 被关
    r = render(PATCHED, '${"foo"?api.getClass()}')
    print("  [4/4] ?api 反射")
    print("         单元格=%s" % r["rendered"].strip()[:120])
    if "ERR" not in r["rendered"]:
        print("      [-] ?api 没关掉！")
        ok = False
    else:
        print("      [+] ?api 已关闭")

    if not ok:
        print("\n[-] 修复对照未通过。", file=sys.stderr)
        return 1

    print("\n[+] L5 全部通过：修复版注入面被真正收窄，不是靠关键字碰运气。")
    print("    对照：相同 payload 打 vuln（19380）依然有效。\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
