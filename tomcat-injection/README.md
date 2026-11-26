# Tomcat 注入靶场

五关，覆盖三类注入：Java SQLi、Tomcat 中间件漏洞、Java 组件注入。
独立编排，跟根 `docker-compose.yml` 完全隔离，只绑 `127.0.0.1`。

**练习手册**：[`Tomcat注入-练习手册.md`](Tomcat注入-练习手册.md)——原理、逐关步骤、
八个真实踩坑复盘（含错误结论原文与实测反证）、防守修复。先看手册再动手效果最好。

## 启动

```bash
./tomcat-injection/up.sh          # 构建 + 启动 + 铺环境（含 buildx 回退）
docker compose -f tomcat-injection/compose.yml down   # 停止
```

首次构建约 1~2 分钟：依赖（Tomcat 8.5.19 tar.gz、MySQL 驱动、fastjson、
spring-expression）已经放在 `deps/`，不需要联网。

## 入口

| 关 | 入口 | 类型 |
|---|---|---|
| L1 | http://127.0.0.1:19200/sqli?id=1 | Java SQL 注入（JDBC 字符串拼接） |
| L2 | `PUT http://127.0.0.1:19200/shell.jsp/` | CVE-2017-12615，PUT 写 webshell |
| L3 | AJP `127.0.0.1:19201` | CVE-2020-1938 Ghostcat，读 WEB-INF |
| L4 | `POST http://127.0.0.1:19200/fastjson` | fastjson 1.2.24 反序列化 + JNDI |
| L5 | `POST http://127.0.0.1:19200/spel?expr=...` | SpEL 表达式注入 |

attacker 事件：`http://127.0.0.1:19202/events`（L4 判题用），`/reset` 清空。

## 容器与服务

- `tomcat-injection-app`：Tomcat 8.5.19 on JRE 8，一个容器承载全部 Web 入口。
  8.5.19 同时命中 L2（影响 8.5.0~8.5.19）和 L3（影响 8.5.x < 8.5.51）。
- `tomcat-injection-db`：MySQL 8.0，不映射宿主机，L1 的数据源。
- `tomcat-injection-attacker`：LDAP 1389 + HTTP 8000，L4 的 JNDI 基础设施。

## 文件结构

```
tomcat-injection/
├── compose.yml             独立编排（3 服务 + 1 网络 + 1 卷）
├── up.sh setup.sh          启动 / 铺环境
├── deps/                   预下载的 Tomcat tar.gz 与 jar（离线可构建）
├── src/                    5 个 Servlet 源码（含修复对照注释）
├── tomcat/
│   ├── Dockerfile          Web 容器构建
│   ├── conf/web.xml        DefaultServlet readonly=false（L2 需要）
│   └── webapps/ROOT/       预编译 class + web.xml（L3 flag 埋在 description）
├── initdb/01-init.sql      L1 的 users 表与 flag
├── attacker/               LDAP + HTTP codebase，L4 恶意类
├── flags/                  五关 flag 留档
└── poc/ghostcat.py         L3 纯标准库 AJP 读取 PoC
```

## 关于 flag

每关 flag 在 `flags/l*.flag`，同时按关卡需要埋进对应位置：L1 在 MySQL
`users.secret`，L2 在 `/flag_l2`（容器内），L3 在 `WEB-INF/web.xml` 的
`description`，L4 在 `/flag_l4`（由恶意类读后外带），L5 在 `/flag_l5`。

## 设计取舍

- **为什么预编译 Servlet 而不是 JSP**：运行镜像用 JRE 就够，不用带 JDK，
  镜像小、启动快；源码在 `src/`，改完用 `--release 8` 重新编译即可。
- **为什么首页映射到 `/home` 而不是 `/`**：`/` 必须留给 DefaultServlet，
  否则 L2 的 PUT 请求会被自己的 Servlet 接管，返回 405。
- **L4 为什么要 `trustURLCodebase=true`**：JDK 8u191 之后默认禁止 JNDI
  从远程 codebase 加载类。这里显式打开，还原 2019 年漏洞的真实环境；
  attacker 端有完整的 bind/search/下载/回传事件链可复核。
