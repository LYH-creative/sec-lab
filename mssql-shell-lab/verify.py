"""
实验台自检：核对 ew 证据与 MSSQL 证据。

用法：
    cd /Users/liyuhang/代码库/靶场/mssql-shell-lab
    /Users/liyuhang/.local/bin/python3.12 verify.py

MSSQL 证据由 `python3 mssql.py all` 生成（先 docker compose up -d 等 healthy）。
实测结论（2026-12-25，SQL Server 2022 CU28 Developer on Linux）：
    Linux 版不支持 xp_cmdshell 与 OLE Automation（都 15392），
    xp_cmdshell 被关 → 调用报 15281；
    这个容器里还能做的只有 OPENROWSET(BULK) 读文件。
"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
EVID = os.path.join(ROOT, "evidence")
EW_REPORT = os.path.join(EVID, "ew_report.json")
MSSQL_REPORT = os.path.join(EVID, "mssql_report.json")


def check_ew():
    print("== ew 端口转发（第 36/40 题）==")
    if not os.path.exists(EW_REPORT):
        print("  [FAIL] 缺少 evidence/ew_report.json，先跑 python3 ew_lab.py")
        return 0, 5
    with open(EW_REPORT, "r", encoding="utf-8") as fh:
        report = json.load(fh)
    cases = report.get("cases", [])
    checks = [
        ("三组实验都跑过", len(cases) == 3),
        ("lcx_tran 正向转发拿到 banner",
         any(c["name"].startswith("lcx_tran") and c.get("ok") for c in cases)),
        ("lcx_listen + lcx_slave 反向转发拿到 banner",
         any("lcx_listen" in c["name"] and c.get("ok") for c in cases)),
        ("ssocksd SOCKS5 代理拿到 banner",
         any("ssocksd" in c["name"] and c.get("ok") for c in cases)),
        ("banner 都来自模拟 3389 服务",
         all("RDP-DUMMY-3389-BANNER" in (c.get("banner") or "") for c in cases)),
    ]
    for name, ok in checks:
        print(("  [OK]   " if ok else "  [FAIL] ") + name)
    return sum(1 for _, ok in checks if ok), len(checks)


def check_mssql():
    print("== MSSQL（第 21 题）==")
    if not os.path.exists(MSSQL_REPORT):
        print("  [FAIL] 缺少 evidence/mssql_report.json")
        print("         先 docker compose up -d 等 healthy，再跑 python3 mssql.py all")
        return 0, 5
    with open(MSSQL_REPORT, "r", encoding="utf-8") as fh:
        report = json.load(fh)
    steps = {s["step"]: s for s in report.get("steps", [])}
    probe = steps.get("probe", {}).get("output", "")
    enable = steps.get("enable", {}).get("output", "")
    xp = steps.get("xp", {}).get("output", "")
    ole = steps.get("ole", {}).get("output", "")
    fil = steps.get("file", {}).get("output", "")

    checks = [
        ("probe：SQL Server 2022 on Linux + sa=sysadmin + 有 show advanced options 项",
         "Microsoft SQL Server 2022" in probe and "sa|1" in probe
         and "show advanced options" in probe),
        ("enable：改 xp_cmdshell 报 15392（Linux 不支持），回读 0|1|0|0",
         "15392" in enable and "xp_cmdshell" in enable
         and "not supported" in enable and "xp_cmdshell|0|1|0|0" in enable),
        ("xp：调用 xp_cmdshell 报 15281（组件被关着，因为根本开不了）",
         "15281" in xp and "blocked access to procedure 'sys.xp_cmdshell'" in xp),
        ("ole：Ole Automation Procedures 同样 15392（Linux 不支持）",
         "15392" in ole and "Ole Automation Procedures" in ole),
        ("file：OPENROWSET(BULK) 能读 /etc/passwd（Linux 上仅剩的能力）",
         "root:x:0:0" in fil),
    ]
    for name, ok in checks:
        print(("  [OK]   " if ok else "  [FAIL] ") + name)
    return sum(1 for _, ok in checks if ok), len(checks)


def main():
    a, b = check_ew()
    c, d = check_mssql()
    print("\n自检结果: %d/%d 通过" % (a + c, b + d))
    sys.exit(0 if (a == b and c == d) else 1)


if __name__ == "__main__":
    main()
