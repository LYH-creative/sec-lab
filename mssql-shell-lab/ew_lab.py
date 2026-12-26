"""
ew（EarthWorm）端口转发命令级实操（真实 ew 二进制，macOS 走 Rosetta 跑 x86_64）。

EarthWorm 的四种基本模式与参数：
    -s lcx_tran    -l 监听端口 -f 主动连接ip -g 主动连接端口     正向：本地端口 -> 目标端口
    -s lcx_listen  -l 监听端口 -e 反弹等待端口                   反向服务端（跑在 VPS）
    -s lcx_slave   -d 反弹目标ip -e 端口 -f 内网目标ip -g 端口   反向客户端（跑在内网机）
    -s ssocksd     -l 本地端口                                   正向 SOCKS5 代理

本机没有真 RDP：用 127.0.0.1:13389 上的 rdp_dummy 模拟"内网目标 3389"；
"VPS" 也用 127.0.0.1 模拟（只是端口不同）。把 13389 换成内网 IP:3389
就是真实场景里的命令。

三组实验：
  1. lcx_tran 正向转发   : ew -s lcx_tran -l 13390 -f 127.0.0.1 -g 13389
  2. lcx_listen+lcx_slave:
       VPS   : ew -s lcx_listen -l 13391 -e 18888
       内网机 : ew -s lcx_slave -d 127.0.0.1 -e 18888 -f 127.0.0.1 -g 13389
  3. ssocksd 正向 SOCKS5 : ew -s ssocksd -l 11080
       Python 发 SOCKS5 CONNECT，经代理连 127.0.0.1:13389

用法：
    python3 ew_lab.py            # 跑三组实验并写 evidence/ew_report.json
    python3 ew_lab.py --verify   # 只读已落盘证据做断言

边界：全部 127.0.0.1 回环，只在本机模拟；ew 二进制来自上游仓库 idlefire/ew
（tools/ew_Readme.txt 保留原 Readme），只在本地教学用。
"""
import argparse
import datetime
import json
import os
import socket
import struct
import subprocess
import sys
import time

from rdp_dummy import start_in_thread, BANNER

ROOT = os.path.dirname(os.path.abspath(__file__))
EVID = os.path.join(ROOT, "evidence")
EW = os.path.join(ROOT, "tools", "ew")
REPORT = os.path.join(EVID, "ew_report.json")

DUMMY_PORT = 13389
TRAN_PORT = 13390
LISTEN_PORT = 13391
RELAY_PORT = 18888
SOCKS_PORT = 11080


def start_ew(args):
    """启动一个 ew 子进程（输出丢弃，避免管道缓冲拖住）。"""
    return subprocess.Popen([EW] + args, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)


def stop_proc(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()


def wait_port(port, timeout=3.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def read_banner(port, timeout=3.0):
    """连上 port 读一行 banner；成功后返回文本。"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5) as sock:
                sock.settimeout(timeout)
                data = sock.recv(200)
                if data:
                    return data.decode("utf-8", "replace").strip()
        except OSError:
            pass
        time.sleep(0.1)
    return ""


def case_lcx_tran():
    command = "ew -s lcx_tran -l %d -f 127.0.0.1 -g %d" % (TRAN_PORT, DUMMY_PORT)
    proc = start_ew(["-s", "lcx_tran", "-l", str(TRAN_PORT), "-f", "127.0.0.1", "-g", str(DUMMY_PORT)])
    try:
        wait_port(TRAN_PORT)
        banner = read_banner(TRAN_PORT)
    finally:
        stop_proc(proc)
    return {"name": "lcx_tran 正向转发", "command": command, "banner": banner,
            "ok": banner == BANNER.decode().strip()}


def case_lcx_listen_slave():
    cmd_listen = "ew -s lcx_listen -l %d -e %d" % (LISTEN_PORT, RELAY_PORT)
    cmd_slave = "ew -s lcx_slave -d 127.0.0.1 -e %d -f 127.0.0.1 -g %d" % (RELAY_PORT, DUMMY_PORT)
    listen = start_ew(["-s", "lcx_listen", "-l", str(LISTEN_PORT), "-e", str(RELAY_PORT)])
    slave = None
    try:
        wait_port(LISTEN_PORT)
        time.sleep(0.3)
        slave = start_ew(["-s", "lcx_slave", "-d", "127.0.0.1", "-e", str(RELAY_PORT),
                          "-f", "127.0.0.1", "-g", str(DUMMY_PORT)])
        time.sleep(0.5)
        banner = read_banner(LISTEN_PORT, timeout=5.0)
    finally:
        if slave is not None:
            stop_proc(slave)
        stop_proc(listen)
    return {"name": "lcx_listen + lcx_slave 反向转发", "command": cmd_listen + "  ||  " + cmd_slave,
            "banner": banner, "ok": banner == BANNER.decode().strip()}


def socks5_via_ew(target_port):
    """通过 127.0.0.1:SOCKS_PORT 的 SOCKS5 代理 CONNECT 到 target_port，读 banner。"""
    with socket.create_connection(("127.0.0.1", SOCKS_PORT), timeout=2) as sock:
        sock.settimeout(3)
        sock.sendall(b"\x05\x01\x00")            # SOCKS5, 1 种认证：无认证
        greet = sock.recv(2)
        if greet != b"\x05\x00":
            return "SOCKS5 greeting failed: %r" % greet
        req = b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack(">H", target_port)
        sock.sendall(req)
        reply = sock.recv(10)
        if not reply or reply[1] != 0:
            return "SOCKS5 connect failed: %r" % reply
        data = sock.recv(200)
        return data.decode("utf-8", "replace").strip()


def case_ssocksd():
    command = "ew -s ssocksd -l %d" % SOCKS_PORT
    proc = start_ew(["-s", "ssocksd", "-l", str(SOCKS_PORT)])
    try:
        wait_port(SOCKS_PORT)
        banner = socks5_via_ew(DUMMY_PORT)
    finally:
        stop_proc(proc)
    return {"name": "ssocksd 正向 SOCKS5", "command": command, "banner": banner,
            "ok": banner == BANNER.decode().strip()}


def ew_version():
    try:
        out = subprocess.run([EW], capture_output=True, text=True, timeout=5)
        for line in (out.stdout + out.stderr).splitlines():
            if "VERSION" in line.upper():
                return line.strip()
    except Exception:
        pass
    return "unknown"


def run_all():
    os.makedirs(EVID, exist_ok=True)
    shutdown_dummy = start_in_thread(DUMMY_PORT)
    try:
        time.sleep(0.1)
        cases = [case_lcx_tran(), case_lcx_listen_slave(), case_ssocksd()]
    finally:
        shutdown_dummy()

    report = {
        "meta": {
            "generated_at": datetime.datetime.now().isoformat(timespec="seconds"),
            "ew": "tools/ew (Mach-O x86_64, 来自 github.com/idlefire/ew，Rosetta 运行)",
            "ew_version": ew_version(),
            "mapping": {
                "dummy_rdp": "127.0.0.1:%d 模拟内网目标 3389" % DUMMY_PORT,
                "vps": "127.0.0.1（不同端口模拟公网 VPS）",
            },
        },
        "cases": cases,
    }
    with open(REPORT, "w", encoding="utf-8") as fh:
        json.dump(report, fh, ensure_ascii=False, indent=2)

    print("ew 端口转发命令级实操（模拟 3389 -> 127.0.0.1:%d）" % DUMMY_PORT)
    print("ew:", report["meta"]["ew_version"])
    for c in cases:
        print("  [%s] %s" % ("OK" if c["ok"] else "FAIL", c["name"]))
        print("        $", c["command"])
        print("        banner:", c["banner"] or "(no response)")
    print("证据落盘:", REPORT)
    return 0 if all(c["ok"] for c in cases) else 1


def verify():
    if not os.path.exists(REPORT):
        print("缺少证据文件，先跑 python3 ew_lab.py")
        return 1
    with open(REPORT, "r", encoding="utf-8") as fh:
        report = json.load(fh)
    cases = report.get("cases", [])
    ok = len(cases) == 3 and all(c.get("ok") for c in cases)
    for c in cases:
        print("  [%s] %s | banner=%s" % ("OK" if c.get("ok") else "FAIL",
                                         c.get("name"), c.get("banner")))
    print("ew 自检:", "3/3 通过" if ok else "失败")
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--verify", action="store_true")
    args = ap.parse_args()
    sys.exit(verify() if args.verify else run_all())


if __name__ == "__main__":
    main()
