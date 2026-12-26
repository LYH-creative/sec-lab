"""
模拟"内网目标 3389 端口"的最简 TCP 服务。

Mac 上没有真的 RDP / Windows 靶机，本文件只在 127.0.0.1:13389 上 accept
连接、回一句固定 banner，用来验证"ew 转发的流量有没有到达目标"。
连上它并读到 banner，就等于"连到了内网 3389"。

单独运行（给手工练习当后台）：
    python3 rdp_dummy.py
被 ew_lab.py 调用：
    from rdp_dummy import start_in_thread, shutdown
"""
import socket
import threading

BANNER = b"RDP-DUMMY-3389-BANNER\n"
DEFAULT_PORT = 13389


def start_in_thread(port=DEFAULT_PORT):
    """起后台线程监听 port；返回 shutdown() 函数。"""
    stop = threading.Event()
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", port))
    server.listen(16)
    server.settimeout(0.3)

    def loop():
        while not stop.is_set():
            try:
                conn, _ = server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.sendall(BANNER)
            except OSError:
                pass
            finally:
                conn.close()
        server.close()

    thread = threading.Thread(target=loop, daemon=True)
    thread.start()

    def shutdown():
        stop.set()
        thread.join(timeout=2)

    return shutdown


def main():
    shutdown = start_in_thread()
    print("[rdp-dummy] listening on 127.0.0.1:%d, Ctrl-C 停止" % DEFAULT_PORT)
    try:
        while True:
            import time
            time.sleep(1)
    except KeyboardInterrupt:
        shutdown()
        print("\n[rdp-dummy] stopped")


if __name__ == "__main__":
    main()
