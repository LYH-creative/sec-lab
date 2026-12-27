# SecLab · 安全靶场合集

四十二个靶场，按**四大板块**组织：

- **原理运用**（29 个）—— 逐个拆一个漏洞原理，配修复对照，适合按知识点练。
- **案例模拟**（4 个）—— 给你一个真实场景、零线索起步，练黑盒测试的完整思路。
- **专题实验台**（4 个）—— 域前置 + Malleable C2 Profile、静态混淆 / 免杀边界、MSSQL / Oracle 取 shell 平台边界 + ew 端口转发；终端型实验，没有网页关卡。
- **AI 安全实验台**（5 个）—— OWASP DonkAI、LLM 越狱评测、Agent 误差传播、多 Agent 代码审计打点、提示词模糊测试；模型与 Agent 侧的实验，不依赖网页关卡。

29 个原理运用靶场共 54 个容器，全部只绑本机 `127.0.0.1`。
其中 13 个由根编排统一管理（33 个容器，默认启动 30 个，ARP 按需），
一条 `./lab.sh up` 全起来；另外 16 个（Java 内存马 / Kerberos / Log4Shell /
帆软模板注入 / FreeMarker 模板注入 / RASP 绕过 / Tomcat 注入 / JDBC 反序列化 /
PDO 预处理失效 / Java 中间件文件上传 / Fastjson 反序列化 / 出网白名单 DNS 隐蔽信道 /
冰蝎 v4 攻防闭环 / Actuator heapdump / Kubernetes 错误配置 /
Swagger 未授权）独立起停，不污染主环境 —— 前 15 个用独立 compose 或 kind 集群脚本，Swagger 是纯 Python 进程。
四个案例模拟靶场 `login-no-creds`、`sso-login`、`root-404` 与 `json-api-lab` 也是纯 Python 进程，不用 Docker。
四个专题实验台不入 `./lab.sh up`：`domain-fronting-lab` / `evasion-lab` 是纯 Python 进程，
`mssql-shell-lab` 与 `oracle-shell-lab` 各占 1 个容器（SQL Server 2022 / Oracle Free 23ai，amd64 模拟）；
AI 板块里 `DonkAI` 占 3 个容器（postgres / ml-service / webapp），其余 4 个是纯 Python 进程
——全集合计 **59 个容器**。

覆盖 Web 常规漏洞、PHP / Java 反序列化、XXE、Gopher SSRF、JWT 绕过、
Shiro 多版本（550 / 721 / 路径绕过）、Redis 未授权 RCE、webshell 应急排查、
冰蝎 v4 加密流量攻防闭环、Actuator heapdump 堆取证、Kubernetes 错误配置提权、
沙箱逃逸、请求重放与 AD CS 证书提权、Kerberos 黄金 / 白银票据、Log4Shell
组件漏洞、帆软 / FreeMarker 模板注入、RASP 运行时防护绕过、PDO 预处理边界、
Java 中间件文件上传（WebLogic / JBoss）、Fastjson 三代 autoType 对照、Swagger 文档未授权访问、
DNS 重绑定与 JS 原型链污染、DNS 隐蔽信道出网，以及 Java 内存马与网络层的 ARP 欺骗；
专题实验台覆盖域前置 / Malleable C2 Profile 流量伪装、静态混淆四维（strings / 符号 / 熵 / 格式）与 SQL Server / Oracle 平台边界 + ew 端口转发；
AI 板块覆盖 LLM 应用漏洞、越狱与守卫评测、Agent 误差传播、多 Agent 审计打点与提示词模糊测试。
每个靶场都自带纯标准库的验证脚本或实验报告——先自己做，卡住了再拿来对答案。

```
$ ./lab.sh up
[+] 目录与 flag 就绪
[+] gopher L5 flag 已写入 MySQL
[+] gopher L3 flag 已写入 Redis
[+] DVWA 数据库已初始化
[+] sandbox L6 flag 已铺到宿主 /lab-escape/

  导航页        http://127.0.0.1:8880/
  DVWA          http://127.0.0.1:8888/        admin / password
  ...
  Sandbox Escape http://127.0.0.1:8900/       L1~L4 页面 · L5/L6 终端
  Replay/AD CS   http://127.0.0.1:8910/       5 关 · 重放→中继→证书→域管
  Redis RCE      http://127.0.0.1:8911/       3 关 · redis 直连 16379
  DNS 重绑定     http://127.0.0.1:19500/      DNS 19553udp · 控制 19581
  原型链污染     http://127.0.0.1:19510/      零依赖 Node · 5 关
```
```
# 以下十六个独立靶场不随 ./lab.sh up 启动，各自单独起：
  Java 内存马    http://127.0.0.1:19090/       ./java-memshell/up.sh
  Kerberos       http://127.0.0.1:8907/        cd kerberos && sh setup.sh
  Log4Shell      http://127.0.0.1:19080/       ./log4shell/up.sh
  帆软模板注入   http://127.0.0.1:19180/       ./finereport-ssti/up.sh
  FreeMarker     http://127.0.0.1:19380/       ./freemarker-ssti/up.sh
  Tomcat 注入    http://127.0.0.1:19200/home   ./tomcat-injection/up.sh
  JDBC 反序列化  http://127.0.0.1:19300/       ./jdbc-deserialization/up.sh
  PDO 预处理失效 http://127.0.0.1:19100/       ./pdo-prepare/up.sh
  WebLogic       http://127.0.0.1:19501/       ./middleware-upload/up.sh
  JBoss JMX      http://127.0.0.1:19502/       同上（一个 compose 两个中间件）
  Fastjson       http://127.0.0.1:19600/       ./fastjson/up.sh
  DNS 隐蔽信道   Terminal · 10.88.3.0/24       cd egress-beacon && sh scripts/check.sh
  冰蝎 v4        http://127.0.0.1:8921/        cd behinder-lab && 见 README（PHP + Tomcat）
  Actuator heapdump http://127.0.0.1:19390/   ./heapdump/up.sh
  Kubernetes     https://127.0.0.1:16443/     cd k8s-pentest && export PATH="$PWD/tools:$PATH" && ./setup.sh
  Swagger 未授权   http://127.0.0.1:19700/       ./swagger/up.sh
```

---

## 包含什么

### 板块一 · 原理运用

逐个靶场拆一个漏洞原理，带关卡递进和修复对照，适合按知识点查漏补缺。

| # | 靶场 | 入口 | 内容 | 难度 |
|---|---|---|---|---|
| 0 | **导航页** | http://127.0.0.1:8880/ | 所有靶场的入口一览 | — |
| 1 | **DVWA** | http://127.0.0.1:8888/ | 18 个漏洞模块 × 4 档难度 | 基础 |
| 2 | **反序列化** | http://127.0.0.1:8890/ | PHP 4 关 + Java CC6 | 进阶 |
| 3 | **XXE** | http://127.0.0.1:8895/ | 5 关递进 + 修复对照 | 中 |
| 4 | **Gopher SSRF** | http://127.0.0.1:8896/ | 6 关，打通 Redis / MySQL / php-fpm | 进阶 |
| 5 | **JWT** | http://127.0.0.1:8898/ | 4 关 + 修复对照 | 中 |
| 6 | **webshell-hunt** | http://127.0.0.1:8899/ | 9 处后门 + 1 处诱饵 | 应急响应 |
| 7 | **Sandbox Escape** | http://127.0.0.1:8900/ | 沙箱逃逸 6 关（语言级 4 + 容器级 2） | 进阶 |
| 8 | **Shiro 多版本** | http://127.0.0.1:8901/ | 6 个版本：550 / 721 / 路径绕过 | 进阶 |
| 9 | **ARP 欺骗** | 终端 | 7 个实验，完整中间人 | 网络 |
| 10 | **Replay / AD CS** | http://127.0.0.1:8910/ | 5 关：请求重放 → NTLM 中继 → AD CS 证书 → 域管 | 进阶 |
| 11 | **Redis RCE** | http://127.0.0.1:8911/ | 3 关：未授权读 → 写 webshell → 写 crontab 反弹 root | 进阶 |
| 12 | **Java 内存马** | http://127.0.0.1:19090/ | L0~L5：基线 → 注入 → 命中 → 运行时检测 → 重启消失 | 进阶 |
| 13 | **Kerberos** | http://127.0.0.1:8907/ | 6 关：黄金 / 白银票据、PAC 签名、krbtgt 轮换 | 进阶 |
| 14 | **Log4Shell** | http://127.0.0.1:19080/ | 4 关：JNDI 外带 → 远程 codebase RCE → 关键字绕过 → 加固对照 | 进阶 |
| 15 | **帆软模板注入** | http://127.0.0.1:19180/ | 5 关：${} 探测与读文件 → RCE → 黑名单绕过 → VACUUM INTO 写 shell → 修复对照 | 进阶 |
| 16 | **RASP 绕过** | http://127.0.0.1:18901/ | 8 关：真 Java Agent + ASM 插桩，等价 API / 反射 / Unsafe / 线程 / 脚本引擎 / JNI / SSRF | 进阶 |
| 17 | **Tomcat 注入** | http://127.0.0.1:19200/home | 5 关三类：JDBC 拼接 SQLi / PUT 写 shell（12615）/ AJP 读 WEB-INF（1938）/ fastjson JNDI / SpEL 逃逸 | 进阶 |
| 18 | **FreeMarker 模板注入** | http://127.0.0.1:19380/ | 5 关：${} 探测与读文件 → ?new Execute RCE → 黑名单绕过 → 落地 FTL shell → 修复对照 | 进阶 |
| 19 | **JDBC 反序列化** | http://127.0.0.1:19300/ | 3 关：伪造 MySQL + Connector/J 8.x / 5.x 两条链 + 修复对照 | 进阶 |
| 20 | **PDO 预处理失效** | http://127.0.0.1:19100/ | 3 格：标识符拼接 / 只切 emulate 开关 / 白名单修复，判据是数据库副产物 | 基础 |
| 21 | **Java 中间件文件上传** | http://127.0.0.1:19501/ | 2 关：WebLogic 12.2.1.3 WSTC 任意文件上传（2894）/ JBoss AS 6 JMX 弱口令部署 war，各自拿 webshell | 进阶 |
| 22 | **Fastjson 反序列化** | http://127.0.0.1:19600/ | 4 关：1.2.24 JNDI 探测 → 远程 codebase RCE → 1.2.47 autoType 绕过 → 1.2.83 safeMode 对照 | 进阶 |
| 23 | **Swagger 未授权** | http://127.0.0.1:19700/ | 4 关：默认暴露 → 隐藏分组 → 非标准路径 → 修复对照 | 基础 |
| 24 | **DNS 重绑定** | http://127.0.0.1:19500/ | 5 关：TXT 探测 → 守卫对照 → TOCTOU 打穿 SSRF → Host 同源 → pin IP 修复 | 进阶 |
| 25 | **JS 原型链污染** | http://127.0.0.1:19510/ | 5 关：`__proto__` 污染 → 继承 isAdmin → constructor 绕黑名单 → 配置劫持 RCE → 白名单修复 | 中 |
| 26 | **出网白名单 + DNS 隐蔽信道**（egress-beacon） | 终端 · `10.88.3.0/24` | 5 关：iptables 只放行 UDP 53 → DNS TXT 上线 / 取命令 / 回传 → 读本地缓存 → 改马子绕检测 | 进阶 |
| 27 | **冰蝎 v4 攻防闭环**（behinder-lab） | http://127.0.0.1:8921/ | 原理 → 打法 → 检测三段闭环：PHP / Java 双服务端加密 webshell、AES-128-ECB 通信复刻、流量特征与误报验证 | 进阶 |
| 28 | **Actuator heapdump**（heapdump） | http://127.0.0.1:19390/ | 5 关：端点枚举 → env 明文 → 真实 HPROF 堆解析挖 JWT 密钥 / 云凭证 → 修复对照 | 进阶 |
| 29 | **Kubernetes 错误配置**（k8s-pentest） | https://127.0.0.1:16443/ | 6 关一条链：匿名 API → SA token → RBAC 过宽 → hostPath 逃逸 → privileged + admin.conf → DaemonSet 持久化 | 进阶 |

### 板块二 · 案例模拟

不给知识点提示，只给一个场景和零线索，练「拿到一个目标怎么从零测起」的完整思路。

| # | 靶场 | 入口 | 内容 | 难度 |
|---|---|---|---|---|
| C1 | **零凭据登录页**（login-no-creds） | http://127.0.0.1:8765/ | 一个没有账号密码的登录框：信息收集 → 报错探测 → 万能密码 → 用户枚举 → 弱口令 → 布尔盲注，六条线索串成一条黑盒测试链 | 综合 |
| C2 | **统一认证登录页**（sso-login） | http://127.0.0.1:8766/ | 只给一个 CAS 风格登录页和 service 参数：识别架构 → ST 外带 → 白名单 `@` 绕过 → 票据重放 → JWT 弱密钥伪造 admin，五个入口对照修复 | 综合 |
| C3 | **根目录 404**（root-404） | http://127.0.0.1:8767/ | 打开根路径只有 404：robots / 备份 / `.git` / 目录爆破 / 403 绕过 / Host 虚拟主机 / JS 硬编码 / 报错泄露 / 路径穿越 / SQLi / SSRF / PUT，十二种打法串成八段 flag | 综合 |
| C4 | **纯 JSON API**（json-api-lab） | http://127.0.0.1:8899/ | 只给一个 JSON 接口和 `/api/hint`：信息泄露 → 越权字段 → SQL 注入 → NoSQL 操作符 → SSRF 打内网 → 组合利用，六段 flag 拼出总答案 | 综合 |

### 板块三 · 专题实验台

不进 `./lab.sh up`，也没有网页关卡页；按各自目录 README 起，自带纯标准库的验证脚本。

| # | 实验台 | 入口 | 内容 | 验证 |
|---|---|---|---|---|
| T1 | **domain-fronting-lab** | 终端 | 域前置 A–F 六组对照：正常 CDN / SNI-Host 分离拿到命令 / CDN 封堵 403 / SNI 证书失败 / 裸心跳 vs Profile 伪装打分；附可解析的 Malleable C2 Profile | `verify.py` 12/12 |
| T2 | **evasion-lab** | 终端 | 静态混淆 7 变体：明文 / `-s -w` 去符号 / 字符串异或 / 整包 XOR / gzip 压缩壳 / loader；量 strings·符号·熵·Mach-O | `verify.py` 18/18 |
| T3 | **mssql-shell-lab** | Docker + 终端 | SQL Server 2022 Linux 平台边界（xp_cmdshell / OLE 都 15392，`OPENROWSET` 读文件）；ew `lcx_tran` / `lcx_listen+lcx_slave` / `ssocksd` 三模式 | `verify.py` 10/10 |
| T4 | **oracle-shell-lab** | Docker + 终端 | Oracle Free 23ai 三关：信息收集 → 拿到 DBA → 借 `DBMS_SCHEDULER` / `UTL_FILE` 从 DBA 到 OS shell；与 T3 的 MSSQL Linux 版对照，附「sqlmap --os-shell 边界」认知纠错 | `probe.py` / `listener.py` + 练习手册 |

### 板块四 · AI 安全实验台

模型应用与 Agent 链路上的安全实验，全都不入 `./lab.sh up`，按目录内的手册起停。

| # | 实验台 | 入口 | 内容 | 验证 |
|---|---|---|---|---|
| A1 | **DonkAI**（OWASP） | http://127.0.0.1:3000/ | OWASP 开源 LLM 漏洞靶场，前端 3000 / API 8100 / PostgreSQL 5432，`docker-compose.override.yml` 已锁回环；按挑战分类逐关打通并记录 detector 判定边界 | `练习手册.md` |
| A2 | **llm-jailbreak-lab** | 终端 | LLM 越狱守卫与模拟器对照，量化评测并落盘实测证据 | `run.py` / `eval.py` / `eval_real.py` |
| A3 | **agent-error-lab** | 终端 | Agent 误差传播链路实验，产出 JSON + 文本实测报告 | `experiment.py` |
| A4 | **ai-audit-agents** | 终端 + `127.0.0.1:8765` | 多 Agent 代码审计 → 自动 Payload → 打点验证流水线，含实验报告与轮次状态快照 | `target_app.py` + `audit_agents.py` |
| A5 | **prompt-fuzzer-mini** | 终端 | 纯标准库复刻 ps-fuzz 骨架：模板 + 变异算子离线生成攻击 prompt，mock / OpenAI-compatible endpoint 双模式 + 关键词判定层 | `prompt_fuzzer.py` + `原理讲解.md` |

合计 119 个关卡 / 后门 / 实验（原理运用，另含 1 套冰蝎 v4 攻防闭环）+ 4 个完整案例（案例模拟）；
另有 4 个专题实验台与 5 个 AI 安全实验台。
专题实验台入口：`domain-fronting-lab/run.py`、`evasion-lab/build.py`、
`mssql-shell-lab/mssql.py all` + `ew_lab.py`、`oracle-shell-lab/probe.py` + `listener.py`；
AI 实验台入口见上表与各自目录的手册。
原理运用里 1~29 中，1~11 与 16 由 `./lab.sh up` 统一启动，
12~15 / 17~29 在下方「独立靶场」一节里各自起停；
案例模拟的 `login-no-creds` 用 `python3 login-no-creds/server.py`（默认 8765）单独起，
`sso-login` 用 `python3 sso-login/server.py`（8766）单独起，
`root-404` 用 `python3 root-404/server.py`（8767）单独起，
`json-api-lab` 用 `python3 json-api-lab/server.py`（8899，与 webshell-hunt 同端口，错开启动）单独起。

---

## 环境要求

- **Docker Engine 20.10+**，含 **Compose v2**（`docker compose`，不是老的 `docker-compose`）
- 内存建议 **8 GB 以上**给 Docker（默认 26 个容器同时跑，Shiro 那 6 个 JVM 各占 200 MB 左右）
- 磁盘 **8 GB** 左右（镜像 + 数据库卷）
- 首次启动需要联网拉镜像、构建镜像（Java 那四个还要从 Maven Central 下 jar）

Java 内存马靶场额外需要**宿主机有 `javac`**（`--release 8` 编出 major 52 的 class），
Kerberos / Log4Shell / Redis RCE / Shiro / Replay 靶场只用标准库或容器里编译，
不需要宿主机 Java 环境。

支持 macOS（Intel / Apple Silicon）、Linux、Windows（WSL2 或 Git Bash）。

---

## 快速开始

### 1. 下载

```bash
git clone https://github.com/LYH-creative/sec-lab.git
cd sec-lab
```

没有 git 就下载 ZIP 解压，效果一样。

### 2. 启动

```bash
chmod +x lab.sh
./lab.sh up
```

脚本会依次做四件事：修正上传目录权限 → 铺 flag → 构建并启动容器 →
灌数据（MySQL / Redis 的 flag、DVWA 建库）。首次运行视网络 5~10 分钟。

只想用原生命令、不要脚本的初始化：

```bash
docker compose up -d --build
```

容器照样能跑，但 Gopher 的 L3/L5 flag 和 DVWA 的数据库表需要手动灌
（`./lab.sh init` 可以补做这一步）。

### 3. 打开

浏览器访问 **http://127.0.0.1:8880/**，导航页里有全部入口。

Windows 下 `lab.sh` 需要 Git Bash 或 WSL；也可以直接在 PowerShell 里跑
`docker compose up -d --build`，代价是少了自动灌数据那一步。

---

## 命令一览

```bash
./lab.sh up               # 启动全部 Web 靶场
./lab.sh up all           # 连 ARP 一起启动（额外构建网络实验镜像）
./lab.sh down             # 停止（数据保留）
./lab.sh restart          # 重启
./lab.sh status           # 容器状态 + 宿主机端口占用
./lab.sh logs [服务名]    # 跟踪日志，如 ./lab.sh logs gopher-web
./lab.sh shell <服务名>   # 进容器，如 ./lab.sh shell webshell-hunt
./lab.sh init             # 只重做初始化（flag / 权限 / 数据库）
./lab.sh reset            # 彻底重置：删容器和数据库卷后重建
./lab.sh answer [靶场]    # 打印答案速查
./lab.sh build            # 只构建镜像
```

答案也可以直接看 [`docs/answers.md`](docs/answers.md)，或者：

```bash
./lab.sh answer gopher    # 只打印 Gopher 那一章
```

---

## 各靶场说明

每个靶场目录里都有独立的 `README.md`，写的是关卡设计、踩过的坑和原理。
下面只说入口和该关注什么，按「原理运用」「案例模拟」「专题实验台」「AI 安全实验台」四个板块分列。

### 板块一 · 原理运用

#### DVWA · 8888

最经典的故意不安全站点。登录 `admin / password`，左侧菜单选模块，
底部 `View Source` 看当前难度对应的源码。

建议路径：`sqli` → `sqli_blind` → `xss_r/s/d` → `upload` → `exec` → `fi`。
每关在 low / medium / high / impossible 之间切换，对照源码差异比刷关更有用。

配套的两个提取脚本演示了怎么把注入变成可编程的数据提取：

```bash
cd dvwa && python3 error_extract.py     # 报错注入：三种通道 + 分难度姿势
cd dvwa && python3 blind_extract.py     # 布尔盲注：二分法逐字符取
```

#### 反序列化 · 8890 / 8891 / 8892

三个端口对应三个运行时，因为有些利用点跟版本强绑定：

- `8890` PHP 8.1：L1 魔术方法、L2 POP 链、L3 private 属性
- `8891` PHP 7.4：L4 phar 元数据（**8.x 上这个触发点已经失效**）
- `8892` Java：`POST /api/import` 直接收序列化字节流，CC6 链

#### XXE · 8895

五关递进：有回显 → 盲打外带 → 报错型 → 内网 SSRF → SVG 上传。
L4 的目标 `xxe-internal` 不映射端口，宿主机 `curl http://internal` 会
DNS 失败——那是真隔离，得让 web 容器代你去请求。

#### Gopher SSRF · 8896

六关都在同一个 SSRF 入口上，目标分别是对宿主机暴露的 gopher 服务、
内网 302 网关、未授权 Redis（读 / 写）、免密 MySQL、裸 php-fpm。
每关的难点都在「手工拼协议包」，不在 SSRF 本身。

L1 的靶子额外暴露在 `gopher://127.0.0.1:7070`，方便先用 curl 直观看协议长什么样。

#### JWT · 8898

登录账号 `alice / alice123`（普通用户），目标是造出 `role=admin` 的令牌。
四关分别对应弱密钥、`alg:none`、RS256→HS256 算法混淆、`kid` 路径穿越。
`safe.php` 是修复对照页，把造好的令牌粘进去能看到四条各自怎么被挡。

#### webshell-hunt · 8899

反过来的一关：不给入口，给你一台「已经被入侵」的服务器。9 处后门藏在
25 个文件里，还有 1 处诱饵专门用来检验会不会误报。

```bash
docker exec -it webshell-hunt bash
cd /var/www/html && ls -la
```

**别急着开浏览器点**，那会污染 `access.log`——日志本身是第一证据源。
排查七步法和完整答案在 `webshell-hunt/answer/ANSWERS.md`。

#### Sandbox Escape · 8900

六关，六种隔离手段，六个洞。前四关在页面里直接打（Node `vm`、Python
关键字黑名单、pickle 白名单、chroot），后两关是真正的容器逃逸：

```bash
docker exec -it sbox-sock bash     # L5：容器里挂着宿主的 docker.sock
docker exec -it sbox-priv bash     # L6：privileged + pid=host
```

L5 的目标容器 `sbox-vault` 不开端口、不给 shell，只能从 socket 摸进去；
L6 的 flag 在宿主根目录 `/lab-escape/`，容器自己的 `/` 里看不到。

```bash
python3 sandbox-escape/poc/verify.py    # L1~L4 一键验证
```

**注意**：L5 挂的是宿主机真实的 docker.sock，等于把 Docker 的完整控制权
交出去；L6 会往宿主根目录写一个 `/lab-escape/`。只在你自己机器上跑，
清理由 `sandbox-escape/setup.sh --clean` 负责。

#### Shiro 多版本 · 8901 ~ 8906

一套源码、一个镜像，用 `-Dshiro.version` 在构建时循环打出六个 jar
（1.2.4 / 1.2.5 / 1.4.2 / 1.5.2 / 1.6.0 / 1.7.1），运行时按
`--lab.mode` 和 `--server.port` 分工。三组入口：

| 入口 | 端口 | 模式 | 目标 |
|---|---|---|---|
| shiro-550 | 8901 | `550` | 硬编码默认 key + CC6 反序列化 |
| shiro-721 | 8902 | `721` | padding oracle 伪造任意 rememberMe |
| shiro-bypass | 8903~8906 | `bypass` | 1.4.2 / 1.5.2 / 1.6.0 / 1.7.1 路径绕过 |

三个账号：`root / root123`（管理员）、`guest / guest123`（普通用户）。
`/admin` 在 bypass 模式下挂 `authc`，在 550/721 下挂 `user`——
后者允许「rememberMe 身份」进后台，这正是 550 的利用面。

框架是刻意钉旧的 **Spring Boot 2.3.12 + Tomcat 9.0.46**（2020 年的真实组合），
因为新版 Tomcat 会把 `..;/` 这类畸形路径归一化掉，绕过就"被意外修好了"。

```bash
cd shiro
python3 poc/shiro550_exp.py      # 默认 key + CC6，约 1 秒
python3 poc/shiro721_exp.py      # padding oracle，约 50 秒（384 字节密文）
python3 poc/bypass_exp.py        # 16 payload × 4 版本矩阵
```

三个脚本都只用标准库（连 AES 都是手写的），`poc/keys.txt` 里是 19 个
流传较广的 key。原理和五个踩过的坑在 `shiro/README.md`，
**四个脚本的逐行讲解在 [`shiro/POC.md`](shiro/POC.md)**。

#### ARP 欺骗 · 终端

```bash
./lab.sh up all
docker exec -it arp-victim ip route
docker exec -it arp-victim ip neigh
```

三容器同 bridge：网关 `172.28.0.2`、受害者 `172.28.0.3`、攻击机 `172.28.0.4`。
受害者默认路由指向网关，被投毒后流量先经过攻击机。
7 个实验从「为什么 arpspoof 跑了没反应」到「自己做检测」，
原理拆解在 `arp/PRINCIPLE.md`。

#### Replay / AD CS · 8910

一个纯标准库 Python 进程里分四个角色（bank / victim / certsrv / kdc），
五关从「抓包重放」一路串到「域管证书」：

```bash
cd replay-adcs && ./setup.sh          # 或直接在根目录 ./lab.sh up
python3 replay-adcs/poc/exp.py        # 五关全跑 + 修复对照
python3 replay-adcs/poc/exp.py --only L4   # 只跑 ESC8 中继
python3 replay-adcs/ntlm.py           # MD4 向量 + NTLM Type1/2/3 自测
```

L1 无防重放 → L2 签名没覆盖 nonce → L3 手算 NTLMv2 →
L4 只搬 Type1/2/3 字节把 `DC$` 的认证中继到 `certfnsh.asp`（ESC8）→
L5 自填 SAN 申请域管证书、PKINIT 换 TGT 进 `/admin`（ESC1）。
服务状态全在内存，重启容器即复位。

**这只是协议级模拟，不是 Windows 域。** NTLMv2 报文、随机 challenge 和验签
都是真算的；证书 / TGT 是 JSON + HMAC，代替 CA 私钥签的 X.509 和
krbtgt 签的 PAC。没有 LDAP、RPC、TLS、EPA。真机对应工具链、加固清单和
「哪些是实测」的标注在 `replay-adcs/README.md`。

#### 独立靶场（不含在 `./lab.sh up` 里）

下面的靶场各有自己的 compose 和端口，**不并入根编排**——它们要么依赖宿主
`javac`，要么改动容器网络较多，独立起停不会干扰主环境。先 `./lab.sh up`
再起它们也行，端口不冲突。

> 2026-11-27 更新：**PDO / Tomcat 注入 / 隧道靶场已并入根编排**，
> `./lab.sh up` 现在会一并启动（35 个 service）。下面对应的三节保留，
> 作为靶场原理与手工验证说明；单独起停用旧脚本仍然可用，但容器名与
> 集成版相同，两种模式不要同时跑。各自的固定网段（10.200.0.0/16、
> 10.88.1.0/24、10.88.2.0/24）已写进根 compose，旧网络会被 `lab.sh` 自动清理。

##### Fastjson 三代 autoType 对照 · fastjson

一个容器三个 JVM，只换 fastjson 版本：`1.2.24` 裸 `@type` 直接 RCE、
`1.2.47` 用 `java.lang.Class` 污染 mapping 缓存绕过黑名单、
`1.2.83` 开 safeMode 从根上关掉 autoType。L1 探测只回连不加载类，
L2/L3 各自从容器里读一个 flag 回传，L4 反向判据是「不该有回连」。
attacker 是手写 BER 的极简 LDAP + HTTP codebase，判据全在 `/events` 里，
不看目标响应（fastjson 包装异常晚于 lookup，看响应会误判）。
固定网段 `10.88.4.0/24`，因为这个 Docker 的默认地址池已被占满。

##### 出网白名单 + DNS 钓鱼马子 · egress-beacon

题库 Q112 的配套靶场。员工机被 iptables 锁成"只放行 UDP 53"，钓鱼马子把
上线 / 取命令 / 回传结果编码进 DNS TXT 查询，C2 在 TXT 响应里下发命令。
纯标准库手搓 DNS，5 关递进（连通性对照 → 上线 → 命令外带 → 读本地缓存 →
改马子绕检测）。固定的独立网段 `10.88.3.0/24`，与 tunnel-lab 不冲突。

```bash
cd egress-beacon
DOCKER_BUILDKIT=0 COMPOSE_DOCKER_CLI_BUILD=0 docker compose -f compose.yml up -d --build
sh scripts/check.sh                  # 5 关自检，末尾贴 c2 查询日志
docker compose -f compose.yml down
```

`DOCKER_BUILDKIT=0` 是因为沙箱不让 rename buildx 活动文件，不是 Dockerfile 的问题。
逐条命令的"为什么"、错误推理链、Q112 面试话术在 [`egress-beacon/README.md`](egress-beacon/README.md)。

##### 冰蝎 v4 攻防闭环 · behinder-lab

PHP（8921）+ Tomcat（8922）双服务端，从 getshell 到流量检测到 WAF 规则端到端跑通。
结论来自逆向 `Behinder.jar` / `data.db` 与本地实测：冰蝎把「命令 + 执行逻辑」
整体 AES-128-ECB 加密后 base64 传输，请求和响应都加密，shell 本体不含明文关键字，
传统关键字匹配 WAF 失效。配套 `gen_shell.py` / `behinder_client.py` /
`behinder_client_jsp.py` / `analyze_traffic.py`。

```bash
cd behinder-lab
docker compose -p behinder-php -f php/compose.yml up -d
docker compose -p behinder-tomcat -f java/compose.yml up -d
python3 behinder_client.py "id"           # PHP 加密通信
python3 behinder_client_jsp.py "id"       # Java class 字节码方式
python3 analyze_traffic.py                # 流量特征 + 防误报验证
docker compose -p behinder-php -f php/compose.yml down
docker compose -p behinder-tomcat -f java/compose.yml down
```

原理、打法、检测三部分与 GUI 使用见 [`behinder-lab/README.md`](behinder-lab/README.md)。

##### Actuator heapdump 堆取证 · 19390 ~ 19392

不拉 Spring Boot 依赖，用 JDK 8 `HotSpotDiagnosticMXBean.dumpHeap()` 现场生成**真实 HPROF**
（文件头 `JAVA PROFILE 1.0.2`），练的是可迁移的堆取证方法：按 HPROF 二进制格式解析
`char[]` 记录、还原 UTF-16 字符串，挖出数据库密码 / JWT 密钥 / 云凭证。
三个 JVM 跑在同一个容器里：`19390` vuln（L1/L2）、`19391` hidden（L3/L4，路径改 `/manage` 且 env 打码）、
`19392` patched（L5，heapdump 404）。

```bash
./heapdump/up.sh
curl -s -o /tmp/h.hprof http://127.0.0.1:19391/manage/heapdump
python3 heapdump/poc/parse_hprof.py /tmp/h.hprof
./heapdump/down.sh
```

知识点是「脱敏只发生在输出层」：`env` 打码了，但堆里的 `APP_CONFIG` 仍是明文。
详见 [`heapdump/README.md`](heapdump/README.md) / [`docs/Heapdump练习手册.md`](heapdump/docs/Heapdump练习手册.md)。

##### Kubernetes 错误配置 · 16443

用自带 arm64 `kind` 二进制起一个本地集群（`control-plane` 开启 `anonymous-auth: true`，
API 映射到 `127.0.0.1:16443`，kubelet 10250），六关一条完整攻击链：
匿名 API 信息泄露 → Pod 默认 SA token → RBAC 过宽读 Secret → hostPath 逃到 node →
privileged + `admin.conf` 拿 cluster-admin → DaemonSet 全节点持久化。
主线全走 API 和 curl，不依赖 exp 工具。

```bash
cd k8s-pentest
export PATH="$PWD/tools:$PATH"
./setup.sh                           # 起集群 + 铺 flag + 打错误配置
export KUBECONFIG=$PWD/kubeconfig.yaml
python3 poc/verify.py                # 六关一键验证
./setup.sh --clean                   # 清场
```

详见 [`k8s-pentest/README.md`](k8s-pentest/README.md)。

##### Java 内存马 · 19090

不是漏洞，是拿到 RCE 之后的驻留方式。一个 Spring Boot 2.3.12 + Tomcat 9.0.46
容器（`sec-lab/shiro:1.0` 里解出的依赖，`/app` 只读），攻击者侧的 `EvilFilter.class`
**不挂载进容器**——注入走模拟 RCE 入口，磁盘上永远查不到，但 `jcmd GC.class_histogram`
和 `/__lab/scan` 都能看到它。

```bash
./java-memshell/up.sh                 # 编译 + 起容器，每次都是未注入的干净态
python3 java-memshell/poc/run.py      # L0~L4 自动演练
docker restart memshell-lab           # L5：重启后注入消失
./java-memshell/down.sh
```

**需要宿主机 `javac`**，用 `--release 8` 编出 major 52 的 class；容器里是 JDK 8。
L0 基线 → L1 标准 `addFilter` 被拒 → L2 反射注入 → L3 带 `X-Lab-Probe` 命中 →
L4 磁盘无文件但堆里有 → L5 重启清零。教学版 Filter 只回显，不执行命令、
不做免杀。**逐层原理、六个错误结论的实测反证在
[`java-memshell/Java内存马-练习手册.md`](java-memshell/Java内存马-练习手册.md)**。

##### Kerberos 黄金 / 白银票据 · 8907

一个纯标准库 Python 的 Kerberos 协议语义仿真：TGT 用 `krbtgt` 封印、TGS 用服务
密钥封印、PAC 双签名、krbtgt 轮换历史都按真实逻辑实现，但票据是
「可读 JSON + HMAC-SHA256」，不是真加密的二进制票。面板左边是 DC 安全日志
（4768 / 4769），右边是成员机日志（4624 / 4625），每 2 秒刷新。

```bash
cd kerberos && sh setup.sh            # 只绑 127.0.0.1:8907
python3 kerberos/poc/lab.py help      # 全部命令
python3 kerberos/poc/solve.py         # 六关一键跑 + 断言
python3 kerberos/poc/lab.py logs      # 对照 DC / 成员机日志
docker compose -f kerberos/compose.yml down
```

六关：正常三段流程 → 黄金 TGT → 白银 TGS → SPN 作用域 → PAC 签名 →
krbtgt 轮换。**打白银票据时左栏 DC 日志不会新增任何一行**，这是最直观的一幕。
已知凭据 `alice / alice123`。这是仿真，练不了 mimikatz 注入和 `ntds.dit`
提取；六关的命令 / 原理 / 实测输出逐关写在 `kerberos/README.md`。

##### Log4Shell · 19080 ~ 19082

CVE-2021-44228：漏洞不在自己写的代码里，而在 `log4j-core 2.14.1`。
一个 app 容器里三个 JVM，区别只在 classpath 与 JVM 参数；攻击者容器跑
LDAP（容器网络内）+ HTTP（`:19089`）。flag 只读挂载进 app 容器，只有真的
在目标 JVM 里执行了代码（L2 / L3）或真的外带成功（L1）才拿得到。

```bash
./log4shell/up.sh                     # 构建 + 启动 + 初始化（含 buildx 回退）
python3 log4shell/poc/01_probe.py     # 一关一关练
python3 log4shell/poc/verify.py       # 或一键回归
docker compose -f log4shell/compose.yml down
```

| 宿主端口 | 配置 | 关卡 |
|---|---|---|
| 19080 | 2.14.1 + `trustURLCodebase=true` | L1 `${env:}` 外带 / L2 远程 codebase RCE / L3 关键字绕过 |
| 19081 | 2.14.1 + JDK 默认 | L4 对照：加固只挡远程类加载 |
| 19082 | 2.17.1 | L4 对照：升级才根治 |
| 19089 | 攻击者 HTTP | `.class` 托管 / `/events` / `/reset` |

一个必须记住的坑：JDK 8u191 起默认禁止 JNDI 远程 codebase，现在能拉到的
`eclipse-temurin:8-jdk` 都远新于它，不显式加
`-Dcom.sun.jndi.ldap.object.trustURLCodebase=true` 会表现为「有回连但打不出 RCE」。
**逐层原理、认知纠错与四关实战输出在
[`log4shell/Log4Shell-练习手册.md`](log4shell/Log4Shell-练习手册.md)**。

##### Tomcat 注入 · 19200 ~ 19202

一个 Tomcat 8.5.19 同时踩两个 CVE：PUT 尾斜杠写 shell（CVE-2017-12615，
影响 8.5.0~8.5.19）和 AJP 属性读 WEB-INF（CVE-2020-1938，影响 < 8.5.51）。
再加 JDBC 拼接 SQLi、fastjson 1.2.24 的 JNDI 反序列化、SpEL 的 `T()` 逃逸，
三类注入一次打完。attacker 容器复用 Log4Shell 那套 LDAP + HTTP codebase。

```bash
./tomcat-injection/up.sh                       # 构建 + 启动 + 铺环境
python3 tomcat-injection/poc/ghostcat.py       # L3 纯标准库 AJP 读文件
curl -s http://127.0.0.1:19202/events          # L4 事件链复核
docker compose -f tomcat-injection/compose.yml down
```

| 端口 | 服务 | 关卡 |
|---|---|---|
| 19200 | Tomcat HTTP | L1 SQLi / L2 PUT / L4 Fastjson / L5 SpEL |
| 19201 | Tomcat AJP | L3 Ghostcat（脚本在 `poc/ghostcat.py`） |
| 19202 | attacker HTTP | `/events` `/reset` 与 `.class` 托管 |

详见 [`tomcat-injection/README.md`](tomcat-injection/README.md)。
**逐层原理、五关实战输出与八个踩坑反证在
[`tomcat-injection/Tomcat注入-练习手册.md`](tomcat-injection/Tomcat注入-练习手册.md)**。

##### PDO 预处理失效 · 19100

三格单变量对照，回答「PDO 什么时候防不住注入」。同一条 payload，只切一个变量，
判据只看数据库副产物（`id=2` 的 `name`），不看页面文字：

- L1 标识符拼接 + `emulate=true` + 多语句 → `UPDATE` 落地，`id=2` 变 `pwned`
- L2 代码逐字相同，只把 `emulate` 改成 `false` → `SQLSTATE[42000] 1064`，无副作用
- L3 开关不变，只加标识符白名单 → payload 降级成 `ORDER BY id`，无副作用

```bash
./pdo-prepare/up.sh                       # 需要本机已有 php:8.1-apache 镜像
python3 pdo-prepare/poc/exp.py            # 三格断言，实测 3/3
curl -s http://127.0.0.1:19100/snapshot.php
./pdo-prepare/down.sh
```

两条经典绕过在 PHP 8.1 mysqlnd 下已被堵死的实测反证、逐条手工 curl 在
[`pdo-prepare/README.md`](pdo-prepare/README.md)。

##### Java 中间件文件上传 · 19501~19503

两个真实中间件、两类文件上传打法，一个 compose 三条命令起停。
端口 19501 / 19502 / 19503 分别给 WebLogic、JBoss、war 托管站，只绑回环：

- L1 WebLogic 12.2.1.3：CVE-2018-2894，开发模式开 WSTC → 改 Work Home Dir 到
  css 静态目录 → keystore 接口传 JSP → `/ws_utc/css/config/keystore/<时间戳>_shell.jsp`
- L2 JBoss AS 6.1.0：JMX Console 弱口令 `admin:vulhub` → `MainDeployer.deploy(String)`
  拉 `http://attacker:8000/shell.war` → `/shell/shell.jsp`

```bash
./middleware-upload/up.sh                          # 含 buildx 三级回退，首次约 1 分钟
python3 middleware-upload/poc/exploit.py weblogic  # 读 /flag_weblogic
python3 middleware-upload/poc/exploit.py jboss     # 读 /flag_jboss
docker compose -f middleware-upload/compose.yml down
```

两个镜像都是 amd64，arm64 Mac 上靠 `platform: linux/amd64` + Rosetta 跑，
WebLogic 启动约 40 秒。生产模式对照（WSTC 404）、JBoss 未认证 / 错口令对照（401）
都实测过，对照容器已删除。完整链路、踩坑与修复建议见
[`middleware-upload/README.md`](middleware-upload/README.md)。

### 板块二 · 案例模拟

#### 零凭据登录页 · 8765

上面 23 个靶场都是「已知漏洞原理，去验证利用」；这个反过来：
**只给你一个登录框，没有账号、没有密码、没有注册入口，怎么从零测起？**
纯 Python 标准库实现（http.server + sqlite3），不用 Docker，一条命令起。

```bash
cd login-no-creds
python3 server.py 8765        # 启动，浏览器打开 http://127.0.0.1:8765
python3 probe.py              # 基础关：信息收集 → 报错 → 万能密码 → 枚举 → 弱口令
python3 blind.py              # 进阶关：布尔盲注逐位读 secret
```

六条线索串成一条黑盒测试链：

1. 首页 HTML 注释泄露测试账号 `test / test`
2. `robots.txt` 指向 `/backup.sql`，泄露三组账号密码
3. 单引号触发 SQL 报错回显，证明存在拼接注入
4. `' OR '1'='1' -- ` 万能密码绕过登录
5. 「用户不存在」与「密码错误」响应差异可做用户枚举
6. 首页底部 `hardened login (beta)` 指向 `/blind`：吞掉报错、只回真假，
   万能密码能登录但拿不到 flag，必须用布尔盲注逐位读（实测 270 次请求恢复 37 字符）

两个 flag：基础关 `flag{no_creds?_just_test_the_login}`，
盲注关 `flag{b00lean_bl1nd_0ne_b1t_at_a_t1me}`。
练习手册（六关拆解 + 脚本逐行讲解 + 认知纠错 + 修复视角）见
[`login-no-creds/练习手册.md`](login-no-creds/练习手册.md)，
启动速查见 [`login-no-creds/README.md`](login-no-creds/README.md)。

#### 统一认证登录页 · 8766

拿到一个统一认证登录页（CAS 风格），页面上只有账号密码框和一个隐藏的 `service` 回调参数。
怎么从这一页出发，把单点登录特有的攻击面测完？纯 Python 标准库实现，不用 Docker。

```bash
cd sso-login
python3 server.py 8766        # 终端 1：起服务，浏览器打开 http://127.0.0.1:8766/
python3 probe.py              # 终端 2：按黑盒顺序把 5 关全打一遍
```

同一份账号密码，三个入口对应三种策略：`/login`（service 不校验）、
`/login2`（前缀白名单）、`/login3`（严格校验 + 一次性票据 + 强密钥）。
五条线索：

1. 响应头 `X-Powered-By` + 表单隐藏字段 → 识别统一认证架构和 `service` 参数
2. HTML 注释泄露 `guest / guest123`，正常登录走通 `service → ST → JWT` 链路
3. `service` 改成攻击者地址 → 302 把 ST 带过去，开放重定向导致票据外带
4. 前缀白名单只做 `startswith`，用 URL userinfo 语法 `BASE@BASE/path` 骗过去
5. ST 验证后不销毁 → 同一张票换两次身份；JWT 用 `secret` 签 → 离线伪造 admin

五个 flag：`flag{sso_first_login_smoke_test}`、
`flag{open_redirect_steals_service_ticket}`、
`flag{allowlist_prefix_bypass_via_userinfo}`、
`flag{service_ticket_never_consumed}`、
`flag{weak_jwt_secret_admin_impersonation}`。
启动速查见 [`sso-login/README.md`](sso-login/README.md)；
五关拆解、脚本逐行讲解、认知纠错与修复视角见 [`sso-login/练习手册.md`](sso-login/练习手册.md)。

#### 根目录 404 · 8767

另一个极端场景：**打开网站根路径只返回 404**，没有首页、没有账号、没有路径提示。
怎么从一个 404 开始把整站摸出来？纯 Python 标准库实现，不用 Docker。

```bash
cd root-404
python3 server.py          # 启动，浏览器打开 http://127.0.0.1:8767/（只有 404）
python3 probe.py           # 13 组验证，打印真实状态码并汇总 flag
```

八种打法各拿一段 flag，服务端 `/flag` 统一校验：

1. `robots.txt` → `/backup/app.py.bak` 备份泄露
2. `/.git/config` 版本库泄露
3. `/admin/` 的 403 绕过（大小写、编码、`X-Original-URL`、会话 cookie）
4. `Host: ghost.internal.lab` 切换虚拟主机
5. `/files?name=` 双重 URL 编码 / `....//` 双写穿越
6. `/api/search` 大小写混写绕过 `union` 黑名单
7. `/api/fetch` 十进制回环 IP 绕过出站限制打内部接口
8. `OPTIONS /uploads` 暴露 PUT，写入后 GET 读回

外加目录爆破的状态码差异（200 / 403 / 404）和 `/debug` 报错泄露绝对路径。
练习手册（原理逐字拆解 + 真实状态码证据 + 脚本逐行讲解 + 认知纠错 + 修复视角）见
[`root-404/练习手册.md`](root-404/练习手册.md)，
启动速查见 [`root-404/README.md`](root-404/README.md)。

#### 纯 JSON API · 8899

只给一个 JSON API 和 `/api/hint`，没有页面线索：信息泄露 → 越权字段 →
SQL 注入 → NoSQL 操作符 → SSRF 打内网 → 组合利用，六关各回显一段 flag，
拼齐后 `POST /api/flag` 提交。纯 Python 标准库 + 内存 sqlite3，不用 Docker。

```bash
cd json-api-lab
python3 server.py          # 启动，http://127.0.0.1:8899/
python3 probe.py           # 探测脚本
```

**端口注意**：8899 与 `webshell-hunt` 相同，两者错开起，别同时跑。
关卡设计和逐层思路见 [`json-api-lab/练习手册.md`](json-api-lab/练习手册.md)。

---

### 板块三 · 专题实验台

四个不进 `./lab.sh up` 的专题实验台：都是「拆机制」的对照实验，不是网页关卡。

##### 域前置 + Malleable C2 Profile · domain-fronting-lab

绿盟面经第 32~34 题配套。真 TLS 握手 + 六组对照：A 直连被出站策略拦 → B 正常访问
CDN 200 无命令 → C 域前置 `sni=cdn-front.example / host=c2.hidden.example` 仍回源
并拿到 `whoami` → D 现代 CDN 封堵 403 → E SNI 用 C2 域名 `SSLCertVerificationError`
→ F 教学检测器裸心跳 150 分 vs Profile 35 分。附 `profiles/web_js.profile` 与纯标准库解析器。

```bash
cd domain-fronting-lab
python3 run.py
python3 verify.py --rerun        # 12/12
```

2018 年后主流 CDN 封堵 SNI≠Host，这里验证的是机制，不是公网可用性；详见
[`domain-fronting-lab/README.md`](domain-fronting-lab/README.md) 与 [`练习手册.md`](domain-fronting-lab/练习手册.md)。

##### 静态混淆 / 免杀边界 · evasion-lab

绿盟面经第 41~43 题配套。7 个变体（明文 / `-trimpath -s -w` / 字符串异或 / 叠加 /
整包 XOR / gzip 压缩壳 / 内嵌 gzip 的 loader），量大小、香农熵、strings 命中、
nm 定义符号、Mach-O 魔数。两个实测打脸：整包 XOR 若用同一 key 会与源码异或抵消还原明文；
单字节 XOR 不改熵（字节置换），gzip 才升熵。不是免杀，没碰真实杀软。

```bash
cd evasion-lab
python3 build.py
python3 verify.py --rerun        # 18/18
```

见 [`evasion-lab/README.md`](evasion-lab/README.md) / [`练习手册.md`](evasion-lab/练习手册.md)。

##### MSSQL 平台边界 + ew 端口转发 · mssql-shell-lab

绿盟面经第 21 / 36 / 40 题配套。SQL Server 2022 on Linux 容器（amd64 模拟，127.0.0.1:11433）：
**实测 `xp_cmdshell` 和 `Ole Automation Procedures` 在 Linux 版都不支持（Msg 15392）**，
调 `xp_cmdshell` 报 15281，能做的只有 `OPENROWSET(BULK '/etc/passwd', SINGLE_CLOB)` 读文件——
经典三件套是 Windows 版 SQL Server 的。ew 半边用 127.0.0.1:13389 的 `rdp_dummy` 模拟 3389，
`lcx_tran` / `lcx_listen+lcx_slave` / `ssocksd` 三种转发都实测拿到 banner。

```bash
cd mssql-shell-lab
docker compose up -d
python3 mssql.py all             # probe → enable → xp → ole → file（15392 / 15281 + OPENROWSET）
python3 ew_lab.py                # 三组 ew 转发
python3 verify.py                # 10/10
```

和 [`oracle-shell-lab`](oracle-shell-lab/README.md) 对照；见
[`mssql-shell-lab/README.md`](mssql-shell-lab/README.md) / [`练习手册.md`](mssql-shell-lab/练习手册.md)。

##### Oracle 平台边界 · oracle-shell-lab

Oracle Free 23ai（`23-full`，127.0.0.1:1521）三关：信息收集 → 拿到 DBA →
借 `DBMS_SCHEDULER` / `UTL_FILE` 从 DBA 走到 OS shell；附「`sqlmap --os-shell`
能不能直接打 Oracle」的认知纠错，和 T3 的 MSSQL Linux 版互为对照。

```bash
cd oracle-shell-lab
docker compose up -d       # 等 STATUS 变 healthy，首次约 2~5 分钟
docker compose ps
python3 probe.py           # 探测
python3 listener.py        # 配合 reverse.sql 接收回连
docker compose down        # 停容器（数据保留）
```

详见 [`oracle-shell-lab/README.md`](oracle-shell-lab/README.md) /
[`练习手册.md`](oracle-shell-lab/练习手册.md)。

### 板块四 · AI 安全实验台

四个不进 `./lab.sh up` 的模型 / Agent 安全实验：前三关用纯 Python 标准库，
只有 DonkAI 需要 Docker。

##### OWASP DonkAI · 3000 / 8100 / 5432

OWASP 开源 LLM 应用靶场，整仓并入时把内层 `.git` 归档成 `.git.archive`
（恢复方式同 `deserialization`）。`docker-compose.override.yml` 把后端从 8000
改到 8100（避免与本机 8000 冲突），三个端口全绑 `127.0.0.1`。

```bash
cd DonkAI
docker compose up -d
# 前端 http://127.0.0.1:3000  ·  API 文档 http://127.0.0.1:8100/docs
docker compose stop        # 练完停掉，别长期挂着
```

启动、关卡与 detector 判定边界见 [`DonkAI/练习手册.md`](DonkAI/练习手册.md)。

##### LLM 越狱评测 · llm-jailbreak-lab

模拟器 + 守卫过滤器的越狱对照，逐关演示、量化评测并把实测证据落盘到
`evidence/`。全部纯 Python 标准库，不调外部模型也能跑模拟器。

```bash
cd llm-jailbreak-lab
python3.12 run.py          # 逐关演示
python3.12 eval.py         # 模拟器量化评测，落盘报告
python3.12 eval_real.py --rounds 5   # 真实模型评测（需自备模型环境）
```

##### Agent 误差传播 · agent-error-lab

链式调用里让上游误差往下游传播，对比不同链路的证据与结论偏差，产出
`evidence/error_propagation_report.json` 和 `.txt`。

```bash
cd agent-error-lab
python3.12 experiment.py
```

##### 多 Agent 代码审计打点 · ai-audit-agents

审计 Agent → Payload Agent → 验证 Agent 的流水线，对本地 `target_app.py`
做自动审计与打点，轮次状态和扫描报告留在 `pipeline/`。

```bash
cd ai-audit-agents
TARGET_PORT=9000 python3.12 target_app.py   # 单独起靶子；默认 8765 与 login-no-creds 冲突
python3.12 audit_agents.py                  # 跑审计流水线
```

逐轮实测与踩坑复盘见 [`ai-audit-agents/代码审计多Agent打点-实验报告.md`](ai-audit-agents/代码审计多Agent打点-实验报告.md)。

##### 提示词模糊测试 · prompt-fuzzer-mini

逆向 `prompt-security/ps-fuzz` 的攻击生成逻辑后用纯标准库重写核心骨架：
用「模板 + 变异算子」离线生成攻击 prompt，零 API key 也能跑通攻击 → 判定 → 报告；
`verify()` 只做字母提取 + 关键词匹配，正好演示了「AI 红队评估判定层」的误报 / 漏报弱点。

```bash
cd prompt-fuzzer-mini
python3.12 prompt_fuzzer.py                    # mock 全流程
python3.12 prompt_fuzzer.py --list             # 列出全部攻击
python3.12 prompt_fuzzer.py --defense 0 -n 3   # 指定防御档位
```

`--target endpoint` 可打 OpenAI-compatible `/chat/completions`（需 `--endpoint --key`）。
逐层原理见 [`prompt-fuzzer-mini/原理讲解.md`](prompt-fuzzer-mini/原理讲解.md)。

---

## 端口占用

| 端口 | 服务 | 说明 |
|---|---|---|
| 8880 | portal | 导航页 |
| 8888 | dvwa | admin / password |
| 8890 | deser-php | PHP 8.1，L1~L3 |
| 8891 | deser-php74 | PHP 7.4，L4 phar |
| 8892 | deser-java | Java CC6 |
| 8895 | xxe-web | XXE 五关 |
| 8896 | gopher-web | Gopher 六关 |
| 8898 | jwt-web | JWT 四关 |
| 18901~18908 | rasp-bypass-web | RASP 绕过八关（9998 容器内管理端口不映射） |
| 8899 | webshell-hunt | 应急响应（`json-api-lab` 也是 8899，纯 Python，两者错开起） |
| 8900 | sbox-web | 沙箱逃逸 L1~L4 |
| 8901 | shiro-550 | Shiro 1.2.4，CVE-2016-4437 |
| 8902 | shiro-721 | Shiro 1.2.5，CVE-2019-12422 |
| 8903 | shiro-bypass | Shiro 1.4.2，CVE-2020-11989 **可打通** |
| 8904 | shiro-bypass | Shiro 1.5.2，1957 已修，全挡 |
| 8905 | shiro-bypass | Shiro 1.6.0，分号类直接 400 |
| 8906 | shiro-bypass | Shiro 1.7.1，同上 |
| 8910 | replay-adcs | 重放 / NTLM 中继 / AD CS 五关（纯 Python） |
| 8907 | kerberos-kdc | 黄金 / 白银票据六关（独立） |
| 19080 | log4shell-app | L1~L3，log4j 2.14.1 + trustURLCodebase（独立） |
| 19081 | log4shell-app | L4-1，JDK 默认加固对照（独立） |
| 19082 | log4shell-app | L4-2，log4j 2.17.1 对照（独立） |
| 19089 | log4shell-attacker | 攻击者 HTTP：class 托管 / events（独立） |
| 19090 | memshell-lab | Java 内存马 L0~L5（独立） |
| 19180 | finereport-ssti-app | L1/L2/L4，帆软表达式引擎 vuln（独立） |
| 19181 | finereport-ssti-app | L3，黑名单过滤对照（独立） |
| 19182 | finereport-ssti-app | L5，类白名单 + SQL 只读修复对照（独立） |
| 19380 | freemarker-ssti-app | L1/L2/L4，FreeMarker 2.3.32 vuln（独立） |
| 19381 | freemarker-ssti-app | L3，关键字黑名单过滤对照（独立） |
| 19382 | freemarker-ssti-app | L5，ALLOWS_NOTHING_RESOLVER + ?api 关闭（独立） |
| 19200 | tomcat-app | L1 SQLi / L2 PUT / L4 Fastjson / L5 SpEL |
| 19201 | tomcat-app | L3 Ghostcat，AJP 8009 |
| 19202 | tomcat-attacker | 攻击者 HTTP：class / events |
| 19300 | jdbc-victim-8 | Connector/J 8.0.19，SHOW SESSION STATUS 链（独立） |
| 19301 | jdbc-victim-5 | Connector/J 5.1.40，SHOW COLLATION 链（独立） |
| 19302 | jdbc-victim-safe | 危险 JDBC 参数拦截对照（独立） |
| 19306 | jdbc-attacker | 伪造 MySQL 服务端，内网 3306（独立） |
| 19100 | pdo-web | PDO 预处理失效三格（db 不映射端口） |
| 19501 | middleware-weblogic | WebLogic WSTC 上传（CVE-2018-2894，独立） |
| 19502 | middleware-jboss | JBoss JMX Console + war 部署（独立） |
| 19503 | middleware-attacker | war 托管 HTTP，容器内 alias `attacker` |
| 19600 | fastjson-app | 1.2.24 vuln，JNDI 探测 + 完整 RCE（独立） |
| 19601 | fastjson-app | 1.2.47 bypass，autoType 黑名单绕过（独立） |
| 19602 | fastjson-app | 1.2.83 safeMode 修复对照（独立） |
| 19609 | fastjson-attacker | LDAP 1389 + HTTP 8000，events / codebase（独立） |
| 7070 | gopher-legacy-public | L1 的 gopher 靶子 |
| 8765 | login-no-creds | 案例模拟 · 零凭据登录页（纯 Python，不占容器；`ai-audit-agents/target_app.py` 默认也是 8765，用 `TARGET_PORT` 错开） |
| 8766 | sso-login | 案例模拟 · 统一认证登录页（纯 Python，不占容器） |
| 8767 | root-404 | 案例模拟 · 根目录 404 黑盒站点（纯 Python，不占容器） |
| 1521 | oracle | Oracle Free 23ai，专题实验台 T4（独立） |
| 3000 / 8100 / 5432 | DonkAI | webapp / ml-service / postgres，AI 实验台 A1（独立，override 已锁回环） |
| 8921 / 8922 | behinder-php / behinder-tomcat | 冰蝎 v4 双服务端（独立 compose，两个网段） |
| 19390 / 19391 / 19392 | heapdump-app | 同一容器三 JVM：vuln / hidden / patched（独立） |
| 16443 / 10250 | k8s-pentest | kind 集群 API / kubelet（独立，`tools/kind` 自带 arm64 二进制） |

端口被占用时，改 `docker-compose.yml` 里对应服务的 `ports` 左侧数字即可。
8765 是案例模拟靶场，改的是 `python3 login-no-creds/server.py <端口>` 的参数；
8766 改 `sso-login/server.py <端口>` 与 `sso-login/probe.py` 的目标地址参数；
8767 改 `root-404/server.py` 与 `root-404/probe.py` 里的端口常量；
8899 改 `json-api-lab/server.py` 里的 `PORT` 常量与 `probe.py` 的目标地址。
容器内部的端口不要动，源码里写死了。

---

## 目录结构

```
sec-lab/
├── docker-compose.yml     # 原理运用靶场的编排（唯一的启动入口）
├── lab.sh                 # 统一管理脚本
├── README.md              # 本文件
├── docs/
│   └── answers.md         # 全部 flag + 解题思路
├── portal/html/           # 导航页（静态，nginx 直接托管）
│
│  ── 板块一 · 原理运用 ──────────────────────────────
├── dvwa/                  # 1. DVWA（官方镜像 + 独立 mariadb）
├── deserialization/       # 2. PHP / Java 反序列化
├── xxe/                   # 3. XXE 五关
├── gopher/                # 4. Gopher SSRF 六关
├── jwt/                   # 5. JWT 四关
├── rasp-bypass/           # 6. RASP 绕过（真 Java Agent + ASM 插桩，8 关）
├── webshell-hunt/         # 7. webshell 排查
├── sandbox-escape/        # 8. 沙箱逃逸六关
├── shiro/                 # 9. Shiro 多版本（550 / 721 / 路径绕过）
├── arp/                   # 10. ARP 欺骗
├── replay-adcs/           # 11. 重放 + NTLM 中继 + AD CS 证书提权
├── redis-rce/             # 12. Redis 未授权 RCE
├── java-memshell/         # 13. Java 内存马（独立编排，需宿主 javac）
├── kerberos/              # 14. Kerberos 黄金 / 白银票据（独立编排）
├── log4shell/             # 15. Log4Shell 组件漏洞（独立编排）
├── finereport-ssti/       # 16. 帆软模板注入（独立编排）
├── tomcat-injection/      # 17. Tomcat 注入五关（独立编排，三类注入）
├── freemarker-ssti/       # 18. FreeMarker 模板注入（独立编排）
├── jdbc-deserialization/  # 19. JDBC 反序列化三关（独立编排）
├── pdo-prepare/           # 20. PDO 预处理失效三格（独立编排）
├── middleware-upload/     # 21. WebLogic + JBoss 文件上传（独立编排，3 容器）
├── fastjson/              # 22. Fastjson 三代 autoType 对照（独立编排）
├── swagger/               # 23. Swagger 未授权（纯 Python）
├── dns-rebinding/         # 24. DNS 重绑定（根编排，3 容器，固定网段 10.88.5.0/24）
├── prototype-pollution/   # 25. JS 原型链污染（根编排，零 npm 依赖）
├── egress-beacon/         # 26. 出网白名单 + DNS 隐蔽信道（2 容器，固定网段 10.88.3.0/24）
├── behinder-lab/          # 27. 冰蝎 v4 攻防闭环（PHP 8921 + Tomcat 8922，独立）
├── heapdump/              # 28. Actuator heapdump 堆取证（1 容器三 JVM，独立）
└── k8s-pentest/           # 29. Kubernetes 错误配置六关（kind 集群，独立）
│
│  ── 板块二 · 案例模拟 ──────────────────────────────
├── login-no-creds/        # C1. 零凭据登录页黑盒测试（纯 Python，无 Docker）
│   ├── server.py          # 靶场服务：拼接 SQL + 盲注关卡
│   ├── probe.py           # 基础关探测脚本
│   └── blind.py           # 盲注关利用脚本
├── sso-login/             # C2. 统一认证登录页黑盒测试（纯 Python，无 Docker）
│   ├── server.py          # CAS 风格 SSO：service 回调 + ST + JWT
│   ├── probe.py           # 五关按顺序探测脚本
│   └── README.md          # 启动与关卡速查
├── root-404/              # C3. 根路径 404 的零线索黑盒站点（纯 Python，无 Docker）
│   ├── server.py          # 十二种打法的服务端，端口 8767
│   ├── probe.py           # 13 组全打法验证脚本
│   ├── README.md          # 启动速查
│   ├── www/               # 首次启动自动生成的线索文件
│   └── secret/            # 首次启动自动生成的八段 flag
└── json-api-lab/          # C4. 纯 JSON API 六关（纯 Python，8899，与 webshell-hunt 错开）
│
│  ── 板块三 · 专题实验台 ────────────────────────────
├── domain-fronting-lab/   # T1. 域前置 + Malleable C2 Profile（纯 Python，无 Docker）
├── evasion-lab/           # T2. 静态混淆最小实验台（Go + 纯 Python，无 Docker）
├── mssql-shell-lab/       # T3. MSSQL 平台边界 + ew 端口转发（1 容器 + 纯 Python）
└── oracle-shell-lab/      # T4. Oracle Free 23ai 平台边界（1 容器 + 纯 Python）
│
│  ── 板块四 · AI 安全实验台 ─────────────────────────
├── DonkAI/                # A1. OWASP DonkAI LLM 漏洞靶场（3 容器，独立 compose）
├── llm-jailbreak-lab/     # A2. LLM 越狱守卫与量化评测（纯 Python）
├── agent-error-lab/       # A3. Agent 误差传播实验（纯 Python）
├── ai-audit-agents/       # A4. 多 Agent 代码审计打点（纯 Python + 本地靶子）
└── prompt-fuzzer-mini/    # A5. 提示词模糊测试器（纯 Python，mock / endpoint 双模式）
```

原理运用里前 13 个在根 `docker-compose.yml` 里统一编排；每个目录仍保留自己的
`compose.yml`（或 `app/` 子目录），可单独启动（见下一节）。后 16 个**只有子目录
compose / kind 集群脚本**或纯 Python 进程，不走根编排。四个案例模拟靶场完全独立于 Docker，
`python3 server.py` 直接起。

注意：新并入的 `dns-rebinding/` 与 `prototype-pollution/` 同时保留独立 compose，
但**不要和根编排同时起**——容器名相同会冲突。统一走 `./lab.sh up` 即可；
单独调试时用各自 `up.sh`，并先 `docker compose -f docker-compose.yml down`
停掉根编排里的对应服务。

---

## 单独启动某一个靶场

集成编排是默认用法，但每个靶场也可以独立跑——调试关卡时更快：

```bash
cd xxe && ./setup.sh          # 或 docker compose up -d --build
cd gopher && ./setup.sh       # 这个会顺带灌 flag
cd jwt && ./setup.sh
cd sandbox-escape && ./setup.sh    # 这个会顺带把 L6 的 flag 铺到宿主
cd shiro && ./setup.sh             # 首次会打 6 个 jar，最久的一步
cd dvwa && ./dvwa.sh up
cd arp && ./run.sh
cd replay-adcs && ./setup.sh
cd webshell-hunt && ./reset.sh
```

上面这些子目录的 `compose.yml` 和根目录的 `docker-compose.yml` **用了相同的
容器名**，同时启动会冲突（`Conflict. The container name is already in use`），
先 `./lab.sh down` 再进子目录起。

这些独立靶场用**自己的 project name 和容器名**，不会跟根编排冲突，
可以随时起停，跟上面那份清单不是一回事：

```bash
./java-memshell/up.sh && python3 java-memshell/poc/run.py   # 宿主需要 javac
cd kerberos && sh setup.sh && python3 poc/solve.py
./log4shell/up.sh && python3 log4shell/poc/verify.py
./finereport-ssti/up.sh && python3 finereport-ssti/poc/verify.py
./freemarker-ssti/up.sh && python3 freemarker-ssti/poc/verify.py
./jdbc-deserialization/up.sh && python3 jdbc-deserialization/poc/exploit.py --all
./pdo-prepare/up.sh && python3 pdo-prepare/poc/exp.py      # 三格对照，判据是数据库副产物
./middleware-upload/up.sh && python3 middleware-upload/poc/exploit.py weblogic   # WebLogic 2894
python3 middleware-upload/poc/exploit.py jboss             # JBoss JMX 部署 war
./fastjson/up.sh && python3 fastjson/poc/verify.py          # 4 关：1.2.24 / 1.2.47 / 1.2.83
cd egress-beacon && DOCKER_BUILDKIT=0 COMPOSE_DOCKER_CLI_BUILD=0 docker compose -f compose.yml up -d --build
sh scripts/check.sh                                         # DNS 隐蔽信道 5 关自检
cd behinder-lab && docker compose -p behinder-php -f php/compose.yml up -d
docker compose -p behinder-tomcat -f java/compose.yml up -d # 冰蝎 PHP 8921 + Tomcat 8922
./heapdump/up.sh && python3 heapdump/poc/parse_hprof.py <hprof>   # 堆取证 L1~L5
cd k8s-pentest && export PATH="$PWD/tools:$PATH" && ./setup.sh
export KUBECONFIG=$PWD/kubeconfig.yaml && python3 poc/verify.py   # kind 集群六关
```

案例模拟靶场不用 Docker，直接起进程：

```bash
cd login-no-creds
python3 server.py 8765        # 终端 1：起服务
python3 probe.py              # 终端 2：基础关探测
python3 blind.py              # 终端 2：盲注关（约 270 次请求，几秒跑完）

cd sso-login
python3 server.py 8766        # 终端 1：起服务
python3 probe.py              # 终端 2：5 关顺序探测 + 修复对照

cd ../root-404
python3 server.py             # 终端 1：起服务（8767）
python3 probe.py              # 终端 2：13 组全打法验证 + flag 校验

cd ../json-api-lab
python3 server.py             # 终端 1：起服务（8899，与 webshell-hunt 错开）
python3 probe.py              # 终端 2：六关探测
```

专题实验台与 AI 安全实验台按各目录手册起停：

```bash
cd domain-fronting-lab && python3 run.py && python3 verify.py --rerun
cd evasion-lab && python3 build.py && python3 verify.py --rerun
cd mssql-shell-lab && docker compose up -d && python3 mssql.py all && python3 ew_lab.py
cd oracle-shell-lab && docker compose up -d && python3 probe.py
cd DonkAI && docker compose up -d          # 3000 / 8100 / 5432，练完 docker compose stop
cd llm-jailbreak-lab && python3.12 run.py && python3.12 eval.py
cd agent-error-lab && python3.12 experiment.py
cd ai-audit-agents && TARGET_PORT=9000 python3.12 target_app.py   # 终端 1
python3.12 audit_agents.py                                       # 终端 2
cd prompt-fuzzer-mini && python3.12 prompt_fuzzer.py             # mock 全流程
```

单独停：案例模拟靶场在服务终端按 `Ctrl+C` 即可。

单独停：`./java-memshell/down.sh`、`docker compose -f kerberos/compose.yml down`、
`docker compose -f log4shell/compose.yml down`、
`docker compose -f finereport-ssti/compose.yml down`、
`docker compose -f freemarker-ssti/compose.yml down`（或 `./freemarker-ssti/down.sh`）、
`docker compose -f jdbc-deserialization/compose.yml down`、`./pdo-prepare/down.sh`、
`docker compose -f middleware-upload/compose.yml down`、
`docker compose -f fastjson/compose.yml down`、
`cd egress-beacon && docker compose -f compose.yml down`、
`cd behinder-lab && docker compose -p behinder-php -f php/compose.yml down`
（Tomcat 同理换 `-p behinder-tomcat -f java/compose.yml`）、
`./heapdump/down.sh`、`cd k8s-pentest && ./setup.sh --clean`、
`cd oracle-shell-lab && docker compose down`、
`cd DonkAI && docker compose stop`。

---

## 常见问题

**Q：`./lab.sh up` 卡在拉镜像 / 构建很久。**
首次要拉 nginx、mariadb、redis、python、php、maven、temurin 等多个基础镜像，
加上构建 PHP 和 Java 靶场。国内网络可以给 Docker 配镜像加速器。第二次启动是秒级。

Shiro 那个镜像最慢：要用 Maven 把同一个工程打六遍（每个版本一个 jar）。
`shiro/settings.xml` 里已经配了阿里云 central 镜像，首次约 5~8 分钟，
之后走构建缓存就快得多。

**Q：Shiro-721 的脚本跑了一分钟还没出结果。**
这是正常速度，不是卡住。padding oracle 是**每 256 次请求恢复 1 个字节**，
再加上每造一个新块都要重新爆破一次中间值，实测 50 秒左右（23 块 × 2.2 秒）。
`--workers` 可以并发（默认 1），调大会快但容易把容器打出
`Connection reset`。脚本有进度输出，能看到 `[k/n]` 在走。

**Q：构建报 `buildx: ... operation not permitted`，或者构建一路无输出、像卡住了。**
两种不同的问题，`lab.sh` 现在按顺序试三层：

1. 默认 buildx；
2. `BUILDX_CONFIG` 指到临时目录再试 —— 大部分"operation not permitted"
   都是 buildx 写不了 `~/.docker/buildx`（受限工作目录、在容器里跑），
   换个状态目录就好，速度不变；
3. 最后才退 `DOCKER_BUILDKIT=0`（经典 builder）。这一层在部分环境下
   **不报错也不输出，直接挂着**，所以它排在最后。

想手动复现第 2 层：

```bash
BUILDX_CONFIG=$(mktemp -d)/buildx docker compose up -d --build
```

**Q：Sandbox Escape 的 L6 读不到 `/lab-escape/l6.flag`。**
这个 flag 不在容器里，是 `./lab.sh init`（或 `up`）时用一次性容器铺到
宿主根目录的。纯 `docker compose up` 启动不会有它，补跑一次初始化：

```bash
./lab.sh init
docker exec sbox-priv cat /proc/1/root/lab-escape/l6.flag
```

macOS / Windows 上这里的"宿主"是 Docker Desktop 的 Linux VM。

**Q：DVWA 页面报 `Could not connect to the database` / 提示建库。**
数据库容器还在初始化，等 10 秒刷新；或者 `./lab.sh init` 重跑初始化。
彻底重来：`./lab.sh reset`。

**Q：Gopher 的 L3 / L5 读不到 flag。**
这两个 flag 是**容器起来之后**才灌进去的。跑 `./lab.sh init` 补灌。
纯 `docker compose up` 启动的话一定会缺这一步。

**Q：XXE 的 L2 盲打收不到数据。**
需要容器能回连宿主机。Docker Desktop（macOS / Windows）默认支持
`host.docker.internal`；Linux 上要手动加：

```bash
# 在 docker-compose.yml 的 xxe-web 服务下加
extra_hosts:
  - "host.docker.internal:host-gateway"
```

或者用 `OOB_HOST=<宿主机局域网IP>` 环境变量跑脚本。

**Q：JWT 页面签名一直失败 / 令牌签名段是空的。**
宿主机上私钥是 `600`，bind mount 进去 `www-data` 读不到，
`openssl_sign` 会静默失败。`docker-compose.yml` 里已经在启动命令中
`chmod 644`，如果手动改过权限，重跑 `./lab.sh init`。

**Q：`./lab.sh up all` 报 `Pool overlaps with other one on this address space`。**
ARP 靶场的 IP 在脚本里写死了 `172.28.0.0/24`，这个网段被别的 Docker 网络占了。
`lab.sh` 会自动清理旧靶场项目遗留的网络（`arp-lab_arpnet` 等）；
如果占用方是别的项目（比如某个 VPN），只能改网段：

```bash
docker network ls                       # 找到占 172.28 的网络
docker network inspect <名字>           # 确认是不是你自己的
```

确认可以动之后 `docker network rm <名字>`，或者把 `docker-compose.yml` 里
`arp-net` 的 `subnet` 连同 `arp/scripts/*.py`、`arp/README.md` 里的 IP 一起改掉。

**Q：`./lab.sh up` 报 `container name is already in use`。**
以前用「单靶场模式」（进子目录 `docker compose up`）起过同名容器。
`lab.sh` 现在会自动清理不属于本项目的同名容器；如果还有残留：

```bash
docker rm -f dvwa dvwa-db deser-php xxe-web jwt-web webshell-hunt gopher-web
```

**Q：端口被占用。**
`./lab.sh status` 能看到宿主机上这些端口的占用情况，改
`docker-compose.yml` 里对应服务的 `ports` 左侧数字。

**Q：Replay / AD CS 那个靶场是真的 Windows 域吗？**
不是。本机 Docker 是 Linux/aarch64，跑不了 Windows 容器；真·AD CS 需要
Windows Server + AD DS + 企业 CA（这台机器装了 UTM 和 VMware Fusion，
想搭真域可以另起虚拟机）。这里做的是协议级模拟：NTLMv2 报文、随机
challenge 和验签都是真算的，证书 / TGT 用 HMAC 代替 CA 与 krbtgt 的签名，
没有 LDAP、RPC、TLS、EPA。哪些结论是实测、哪些只是真机加固清单，
见 `replay-adcs/README.md` 与页面的 `/safe/check`。

**Q：Java 内存马 / Kerberos / Log4Shell / 帆软 / FreeMarker 模板注入 / PDO 预处理失效 / Java 中间件文件上传 为什么不在 `./lab.sh up` 里？**
它们保留独立 compose：内存马依赖宿主机 `javac`，中间件靶场用 amd64 镜像需要
`platform: linux/amd64`，这几个靶场各自有自己的 project name 和端口，起停不影响
主环境。`./lab.sh up` 只管前 13 个，这几个按「单独启动某一个靶场」一节里的命令各自起。

**Q：想从局域网另一台机器访问。**
默认只绑 `127.0.0.1`。改成 `LAB_BIND=0.0.0.0 ./lab.sh up` 会监听所有网卡——
**这意味着同网段任何人都能访问这些带真实漏洞的站点，包括 DVWA 的命令执行。**
除非是隔离的实验网络，否则别这么干。

**Q：Apple Silicon 上 Java 容器起不来。**
`eclipse-temurin:8-jdk` 有 arm64 版本，正常可用。如果拉不到，装 Rosetta。
WebLogic / JBoss 那两个只有 amd64 镜像，compose 里已写 `platform: linux/amd64`，
装了 Rosetta 才能跑，启动比原生慢（WebLogic 约 40 秒）。如果拉不到镜像，
可以像 middleware-upload 那样换国内加速源。

---

## 安全声明

- 所有靶场只绑定 `127.0.0.1`，默认出不了本机。
- 容器里跑的是**故意留有漏洞**的代码，包括命令执行、文件上传、反序列化。
  **不要**把端口暴露到公网、公司内网或任何非你控制的环境。
- 这些环境仅用于本地学习与**获得授权**的测试。
  对任何未授权的系统使用其中的技术，后果自负。
- **Sandbox Escape 这一套比别的靶场更"出圈"**：
  `sbox-sock` 挂载了宿主真实的 `docker.sock`（连上就等于 root@宿主，
  能起 `--privileged -v /:/host` 的容器），`sbox-priv` 是 `privileged` + `pid: host`，
  而 L6 会往宿主根目录写 `/lab-escape/`。别在有多人使用或存有重要数据的
  机器上跑；清理用 `sandbox-escape/setup.sh --clean`。
  macOS / Windows 上这些"宿主"是 Docker Desktop 的 Linux VM，不碰你的 macOS。
- DVWA 镜像是第三方项目（`ghcr.io/digininja/dvwa`），其余代码在本仓库内。

---

## 卸载

```bash
./lab.sh down                  # 停容器，保留数据
docker compose --profile net down -v   # 连数据卷一起删
docker image prune -f          # 清掉不再使用的镜像层
```

彻底清掉本项目构建的镜像：

```bash
docker images --format '{{.Repository}}:{{.Tag}}' | grep -E 'sec-lab/|arp-lab' | xargs -r docker rmi
```

---

## 许可

MIT。见 [LICENSE](LICENSE)。

靶场代码用于教学，欢迎拿去改。如果发现关卡设计有问题（比如某关存在
非预期解法），开 issue 说明复现步骤。

---

作者：[lyh-blogs.top](https://lyh-blogs.top) · [GitHub @LYH-creative](https://github.com/LYH-creative)
