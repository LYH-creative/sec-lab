#!/usr/bin/env python3
"""Oracle 靶场连通性探测：只检查 1521 端口，零第三方依赖。

用法：
  python3 probe.py                  # 默认 127.0.0.1:1521
  python3 probe.py <host> [port]
"""

import socket
import sys


def probe(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=3):
            return True
    except OSError:
        return False


def main() -> None:
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 1521
    ok = probe(host, port)
    print(f"[*] target: {host}:{port}")
    print(f"[+] TCP {port} open" if ok else f"[-] TCP {port} closed/filtered")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
