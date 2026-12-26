#!/usr/bin/env python3
"""极简反弹 shell 监听器：只用标准库，零第三方依赖。

用法：
  python3 listener.py            # 监听 0.0.0.0:4444
  python3 listener.py 4444       # 指定端口

拿到连接后直接敲命令，Ctrl-C 退出。
"""

import select
import socket
import sys


def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 4444
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(1)
    print(f"[*] listening on 0.0.0.0:{port}")
    conn, addr = srv.accept()
    print(f"[+] connection from {addr}")
    try:
        while True:
            readable, _, _ = select.select([conn, sys.stdin], [], [])
            for src in readable:
                if src is conn:
                    data = conn.recv(4096)
                    if not data:
                        print("\n[-] connection closed")
                        return
                    sys.stdout.write(data.decode(errors="replace"))
                    sys.stdout.flush()
                else:
                    line = sys.stdin.readline()
                    if not line:
                        return
                    conn.sendall(line.encode(errors="replace"))
    except KeyboardInterrupt:
        pass
    finally:
        conn.close()
        srv.close()


if __name__ == "__main__":
    main()
