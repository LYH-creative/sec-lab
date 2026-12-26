# root-404 · 根路径 404 的零线索黑盒靶场

打开 `http://127.0.0.1:8767/` 只有一个 404，没有账号、没有路径提示。
入口要靠黑盒测试自己找：robots、备份、`.git`、目录爆破、403 绕过、
Host 虚拟主机、前端 JS、报错页、路径穿越、SQLi、SSRF、HTTP PUT。

纯 Python 标准库，无 Docker、无第三方依赖。线索文件首次启动时自动生成。

## 启动

```bash
cd /Users/liyuhang/代码库/靶场/root-404
python3 server.py
```

## 验证

另开一个终端：

```bash
python3 /Users/liyuhang/代码库/靶场/root-404/probe.py
```

`probe.py` 按 STEP 0~13 打印真实状态码、响应片段和八段 flag，最后在 `/flag` 校验完整 flag。
想自己先打，`server.py` 里每项打法都有注释；卡住了再看脚本对答案。

原理逐字拆解、每关真实输出、源码行号、认知纠错和修复视角见 [`练习手册.md`](练习手册.md)。

## 文件

- `server.py` —— 服务端，端口 8767，绑 `127.0.0.1`
- `probe.py` —— 全打法验证脚本（stdlib urllib）
- `www/` —— 首次启动自动生成的线索文件（robots.txt / backup / .git / static）
- `secret/` —— 首次启动自动生成的八段 flag 文件

停止服务：在运行 `server.py` 的终端按 `Ctrl+C`。
