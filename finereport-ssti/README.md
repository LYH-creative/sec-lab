# 帆软（FineReport）模板注入练习靶场

一个本地可跑的 SSTI 靶场，模拟帆软报表引擎里 `${}` 表达式求值这条攻击面。
从 `7*7` 探测开始，一路打到 SQL 函数 + `VACUUM INTO` 写 shell，最后给一关
能力收窄的修复对照。

配套详细教程：`docs/FineReport-模板注入练习手册.md`

## 为什么说清楚这个

帆软是商业软件，没有公开 jar、没有免费 Docker 镜像，也没法在机器上随手起一个
真实环境。所以这里用 JDK 8 自带的 Nashorn 脚本引擎模拟帆软的表达式引擎：
两者在"能求值表达式、能调用 Java 类、能调内置函数"这一点上行为一致。

因此练的是**可迁移的思路**——探测注入点、理解引擎能力面、绕过黑名单、
用写文件把一次性注入变成持久化后门——而不是某个具体版本的帆软 payload。
真实帆软的利用链在手册第 5 节对照，差异也如实写在那里。

## 快速开始

```bash
cd ~/代码库/靶场
./finereport-ssti/up.sh                        # 构建 + 启动 + 初始化
python3 finereport-ssti/poc/verify.py          # 一键回归，四个 flag 全拿到才算通过
docker compose -f finereport-ssti/compose.yml down   # 停
```

`up.sh` 已封装本机 buildx 的三级回退（`~/.docker/buildx` 不可写时报
`operation not permitted`），不用手动配 `BUILDX_CONFIG`。

单独打某一关：

```bash
python3 finereport-ssti/poc/01_probe.py
python3 finereport-ssti/poc/02_file_read.py
python3 finereport-ssti/poc/03_rce.py
python3 finereport-ssti/poc/04_bypass.py
python3 finereport-ssti/poc/05_sql_chain.py
python3 finereport-ssti/poc/06_patched.py
```

## 端口与关卡

- `19180` vuln：无过滤。L1 表达式探测、L2 RCE、L4 SQL 写 shell
- `19181` filtered：天真关键字黑名单。L3 绕过
- `19182` patched：ClassFilter 白名单 + `FILE()` 禁用 + SQL 只读。L5 修复对照

四个 flag 分别在容器的 `/flag_l1` ~ `/flag_l4`，由 `flags/` 只读挂载进去。

## 目录结构

- `app/Main.java`：服务端全部逻辑。模板解析、表达式求值、内置函数、三种模式
- `app/templates/sales.cpt`：帆软风格报表模板，漏洞触发点是 `${param}` 那一行
- `app/Dockerfile`：JDK 8 + 从 Maven 拉 sqlite-jdbc 和 slf4j-api
- `app/start.sh`：先初始化 SQLite，再起三个不同 mode 的 JVM
- `app/webroot/`：SQL 写 shell 的落地目录，挂到宿主机方便查看
- `poc/`：六支脚本，全部 Python 标准库，从探测到修复对照
- `flags/`：四个关卡 flag
- `compose.yml`：独立编排，独立网络，不并入根 `docker-compose.yml`
- `up.sh` / `setup.sh`：启动与重置

## 核心设计

**漏洞点只有一处**。`Main.java` 里把模板字符串里的 `param` 原样替换成请求参数，
于是用户内容直接成为表达式源码的一部分。这和真实帆软里参数被
`Calculator#evalValue` 求值属于同一类问题。

**内置函数决定危害上限**。引擎注册了 `FILE(path)`、`SQL(conn, sql)`、`ENV(name)`。
探测阶段只是算术，一旦确认表达式会求值，这些函数就是现成的文件读取和 SQL 执行原语。

**写 shell 用的是真 SQLite**。`SQL("FRDemo", "VACUUM INTO '/app/webroot/shell.cpt'")`
会真的让 sqlite-jdbc 把整个数据库导出成文件，不是用 Java 文件 API 模拟。
落地文件被访问时，`Main.java` 抠出标记之间的表达式再求值一次，等价于 JSP 容器执行 webshell。

**修复关删的是能力，不是字符**。L3 的黑名单可以用 JS 字符串拼接绕过；
L5 用 ClassFilter 限制可访问的 Java 类、直接禁用 `FILE()`、把 SQL 限制为只读，
同样的 payload 全部失效，而 `7*7` 照常算出 49。

## 踩过的坑

- sqlite-jdbc 运行时依赖 slf4j-api，只下前者会 `NoClassDefFoundError: org/slf4j/LoggerFactory`，Dockerfile 里两个都拉。
- 三个 JVM 共用同一个 SQLite 文件，各自初始化会抢锁；`start.sh` 先用一个 `port=0` 的短命进程建库，其余传 `no-init`。
- POC 解析回显时不能只取 `rendered=` 后第一行——渲染结果本身是多行 XML，flag 在中间的单元格里。
- 模板注释里如果写了 `${...}`，会被引擎一并扫描求值，产生误导性的 `ERR:`。

## 边界

所有端口只绑 `127.0.0.1`，别改成 `0.0.0.0`。L2/L3/L4 的 payload 是真能在容器里
执行命令、往容器磁盘写文件的——仅在你自己机器上练，不要放进多人可访问的网络。
