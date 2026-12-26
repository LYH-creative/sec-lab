"""
MSSQL 容器驱动（宿主机侧，纯 Python 标准库）。

macOS 宿主机没有 sqlcmd，所有 SQL 都通过 `docker exec` 进容器跑。
这让"宿主机一个命令"就能完成整条练习，而不需要在 Mac 上装 mssql-tools。

子命令：
    check   看容器状态 + 连接测试（SELECT @@VERSION / 登录名 / 是否 sysadmin）
    probe   执行 sql/00_probe.sql（看当前配置）
    enable  执行 sql/01_enable_xp_cmdshell.sql（开 xp_cmdshell）
    xp      执行 sql/02_xp_cmdshell.sql（Linux 上预期 15281：组件开不了）
    ole     执行 sql/03_ole_test.sql（Linux 上预期 15392，反证对照）
    file    执行 sql/04_file_read_test.sql（OPENROWSET(BULK) 读 /etc/passwd，Linux 可用）
    sql     执行任意单条 SQL：python3 mssql.py sql "SELECT 1"
    all     依次跑以上五步，结果落盘 evidence/mssql_report.json

用法：
    docker compose up -d && docker compose ps      # 等 healthy
    python3 mssql.py check
    python3 mssql.py all

边界：容器只监听 127.0.0.1:11433；sa 密码是本地实验口令，不要复用。
"""
import argparse
import datetime
import json
import os
import platform
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
EVID = os.path.join(ROOT, "evidence")
SQL_DIR = os.path.join(ROOT, "sql")

CONTAINER = "mssql-shell-lab"
SQLCMD = "/opt/mssql-tools18/bin/sqlcmd"
SA_PASSWORD = "Lab@Passw0rd!2026"
STEPS = [
    ("probe", "00_probe.sql"),
    ("enable", "01_enable_xp_cmdshell.sql"),
    ("xp", "02_xp_cmdshell.sql"),
    ("ole", "03_ole_test.sql"),
    ("file", "04_file_read_test.sql"),
]


def docker_sql(sql_text, timeout=90):
    """把一段 SQL 通过 docker exec sqlcmd 送进容器，返回 (returncode, stdout+stderr)。"""
    cmd = [
        "docker", "exec", "-i", CONTAINER, SQLCMD,
        "-S", "localhost", "-U", "sa", "-P", SA_PASSWORD,
        "-C", "-W", "-s", "|", "-Q", sql_text,
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return proc.returncode, (proc.stdout + proc.stderr).strip()


def container_status():
    """返回 docker inspect 的 Status/Health 字符串；容器不存在时返回 None。"""
    proc = subprocess.run(
        ["docker", "inspect", "-f", "{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}", CONTAINER],
        capture_output=True, text=True,
    )
    if proc.returncode != 0:
        return None
    return proc.stdout.strip()


def read_sql_file(name):
    with open(os.path.join(SQL_DIR, name), "r", encoding="utf-8") as fh:
        return fh.read()


def cmd_check():
    status = container_status()
    print("[check] container status:", status or "不存在")
    if not status:
        print("        先 docker compose up -d")
        return 1
    if "healthy" not in status:
        print("        还没 healthy，等几秒再看：docker compose ps")
        return 1
    rc, out = docker_sql("SELECT @@VERSION AS version; SELECT SUSER_SNAME() AS login_name, IS_SRVROLEMEMBER('sysadmin') AS is_sysadmin;")
    print("[check] sqlcmd rc=%d" % rc)
    print(out)
    return 0 if rc == 0 else 1


def cmd_sql(sql):
    rc, out = docker_sql(sql)
    print(out)
    return rc


def cmd_all():
    os.makedirs(EVID, exist_ok=True)
    steps = []
    for name, fname in STEPS:
        sql = read_sql_file(fname)
        rc, out = docker_sql(sql)
        print("==== %s (%s) rc=%d ====" % (name, fname, rc))
        print(out)
        print()
        steps.append({"step": name, "file": "sql/" + fname, "returncode": rc, "output": out})

    report = {
        "meta": {
            "generated_at": datetime.datetime.now().isoformat(timespec="seconds"),
            "platform": platform.platform(),
            "python": platform.python_version(),
            "container": CONTAINER,
            "container_status": container_status(),
            "image": "mcr.microsoft.com/mssql/server:2022-latest (linux/amd64)",
            "sa_password": SA_PASSWORD,
        },
        "steps": steps,
    }
    out_path = os.path.join(EVID, "mssql_report.json")
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, ensure_ascii=False, indent=2)
    print("证据落盘:", out_path)
    return 0


def main():
    ap = argparse.ArgumentParser(description="MSSQL 容器练习驱动")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("check")
    sub.add_parser("probe")
    sub.add_parser("enable")
    sub.add_parser("xp")
    sub.add_parser("ole")
    sub.add_parser("file")
    sub.add_parser("all")
    p_sql = sub.add_parser("sql")
    p_sql.add_argument("text", help="要执行的 SQL")
    args = ap.parse_args()

    if args.cmd in ("check", None):
        sys.exit(cmd_check())
    if args.cmd == "sql":
        sys.exit(cmd_sql(args.text))

    mapping = {"probe": "00_probe.sql", "enable": "01_enable_xp_cmdshell.sql",
               "xp": "02_xp_cmdshell.sql", "ole": "03_ole_test.sql",
               "file": "04_file_read_test.sql"}
    if args.cmd in mapping:
        rc, out = docker_sql(read_sql_file(mapping[args.cmd]))
        print(out)
        sys.exit(rc)
    if args.cmd == "all":
        sys.exit(cmd_all())
    sys.exit(1)


if __name__ == "__main__":
    main()
