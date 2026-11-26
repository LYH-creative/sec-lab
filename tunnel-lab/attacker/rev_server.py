#!/usr/bin/env python3
"""L3 反向 SOCKS —— 攻击机侧控制端（Python 标准库实现）。

它同时扮演三个角色：
- 9001：控制服务端，等边界机的 agent 主动连上来。
- 9002：数据服务端，agent 为每个会话新建一条数据连接，首行带 sid。
- 1080：本地 SOCKS5 代理，浏览器 / curl 把流量交给它。

流程：本地 SOCKS 收到 CONNECT -> 给 agent 发 CONNECT host port
      -> agent 回 OK -> 把本地连接与对应 sid 的数据通道对接 -> 双向转发。
"""

import socket
import struct
import threading
import uuid

CTRL_PORT = 9001
DATA_PORT = 9002
SOCKS_PORT = 1080

ctrl_sock = None
send_lock = threading.Lock()
pending = {}       # sid -> 本地 SOCKS socket，等数据通道对接
data_channels = {}  # sid -> agent 的数据连接，先到先缓存
status = {}        # sid -> {"ok": bool, "event": Event}


def recv_exact(sock, n):
    """精确读 n 字节，读不满返回 None。"""
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def recv_line(sock):
    buf = b""
    while b"\n" not in buf:
        chunk = sock.recv(1)
        if not chunk:
            return None
        buf += chunk
    return buf.decode(errors="replace").strip()


def pipe(a, b):
    def copy(src, dst):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    t = threading.Thread(target=copy, args=(a, b), daemon=True)
    t.start()
    copy(b, a)
    t.join(timeout=2)
    a.close()
    b.close()


def data_listener():
    """接受 agent 的数据连接，读首行 sid，然后等待本地 SOCKS 来对接。"""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", DATA_PORT))
    srv.listen(20)
    while True:
        conn, _ = srv.accept()
        sid = recv_line(conn)
        if sid is None:
            conn.close()
            continue
        local = pending.pop(sid, None)
        if local:
            pipe(local, conn)
        else:
            data_channels[sid] = conn


def ctrl_listener():
    """接受 agent 的控制连接，处理 OK / ERR 回报。"""
    global ctrl_sock
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", CTRL_PORT))
    srv.listen(5)
    print(f"[server] control channel listening on :{CTRL_PORT}", flush=True)
    while True:
        conn, _ = srv.accept()
        ctrl_sock = conn
        print("[server] agent connected", flush=True)
        threading.Thread(target=read_ctrl, args=(conn,), daemon=True).start()


def read_ctrl(ctrl):
    while True:
        line = recv_line(ctrl)
        if line is None:
            break
        parts = line.split(maxsplit=2)
        if not parts:
            continue
        if parts[0] not in ("OK", "ERR") or len(parts) < 2:
            continue
        st = status.get(parts[1])
        if not st:
            continue
        st["ok"] = parts[0] == "OK"
        st["event"].set()


def parse_socks_request(conn):
    """完成 SOCKS5 握手，返回 (host, port)，失败返回 None。"""
    greeting = recv_exact(conn, 2)
    if greeting is None or greeting[0] != 0x05:
        return None
    nmethods = greeting[1]
    methods = recv_exact(conn, nmethods)
    if methods is None:
        return None
    conn.sendall(b"\x05\x00")  # 选 00 = NO AUTH

    header = recv_exact(conn, 4)
    if header is None or header[1] != 0x01:  # 只支持 CONNECT
        return None
    atyp = header[3]
    if atyp == 0x01:
        raw = recv_exact(conn, 4)
        if raw is None:
            return None
        host = socket.inet_ntoa(raw)
    elif atyp == 0x03:
        length = recv_exact(conn, 1)
        if length is None:
            return None
        raw = recv_exact(conn, length[0])
        if raw is None:
            return None
        host = raw.decode(errors="replace")
    else:
        return None
    port_bytes = recv_exact(conn, 2)
    if port_bytes is None:
        return None
    port = struct.unpack("!H", port_bytes)[0]
    return host, port


def handle_socks(conn):
    target = parse_socks_request(conn)
    if not target:
        conn.close()
        return
    host, port = target
    sid = uuid.uuid4().hex
    event = threading.Event()
    status[sid] = {"ok": False, "event": event}

    with send_lock:
        if ctrl_sock is None:
            conn.close()
            return
        ctrl_sock.sendall(f"CONNECT {sid} {host} {port}\n".encode())

    if not event.wait(timeout=10) or not status[sid]["ok"]:
        conn.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")  # 连接失败
        conn.close()
        return

    conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")  # 成功
    print(f"[server] {sid} -> {host}:{port}", flush=True)

    data_conn = data_channels.pop(sid, None)
    if data_conn:
        pipe(conn, data_conn)
    else:
        pending[sid] = conn


def socks_listener():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", SOCKS_PORT))
    srv.listen(20)
    print(f"[server] local socks5 on :{SOCKS_PORT}", flush=True)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle_socks, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    for fn in (ctrl_listener, data_listener, socks_listener):
        threading.Thread(target=fn, daemon=True).start()
    threading.Event().wait()
