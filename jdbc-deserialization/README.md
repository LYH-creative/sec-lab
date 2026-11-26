# JDBC 反序列化练习靶场

> 完整讲解见 [`JDBC反序列化-练习手册.md`](JDBC反序列化-练习手册.md)：纯 curl 手工解法、四个脚本逐层拆解、MySQL 报文与 gadget 原理、五条错误推理链对照。

三关各有主题，覆盖 MySQL Connector/J 的两条经典链和一条修复对照：

| 关卡 | 主题 | 地址 | 驱动 | 触发参数 | 内置查询 |
|---|---|---|---|---|---|
| L1 | 拦截器劫持 | http://127.0.0.1:19300/ | Connector/J 8.0.19 | `autoDeserialize=true` + `queryInterceptors=...ServerStatusDiffInterceptor` | `SHOW SESSION STATUS` |
| L2 | 排序规则投毒 | http://127.0.0.1:19301/ | Connector/J 5.1.40 | `autoDeserialize=true` + `detectCustomCollations=true` | `SHOW COLLATION` |
| L3 | 堵住入口 | http://127.0.0.1:19302/ | 同 L1 | 服务端拒绝危险参数 | — |

主题串起来是一条攻防线：L1 连接阶段就 RCE，L2 换版本要换触发链，L3 掐掉入口参数链子就断。

攻击者伪造 MySQL 服务端监听容器内网 `3306`，宿主机调试端口 `19306`。

## 起停

```bash
./jdbc-deserialization/up.sh
python3 jdbc-deserialization/poc/exploit.py --all
docker compose -f jdbc-deserialization/compose.yml down
```

flag 文件在 `flags/`，首次启动时自动生成；想换内容直接改文件再重启受害者容器。
gadget 执行结果落在 `out/l1.txt`、`out/l2.txt`。

## 结构

```
jdbc-deserialization/
├── compose.yml              # 独立 project + 独立网络，端口只绑 127.0.0.1
├── up.sh                    # 一键构建启动
├── attacker/
│   ├── Dockerfile           # 两阶段：JDK 8 生成 CC6 → python:3.12-alpine 跑服务端
│   ├── Cc6Gen.java          # 手写 CommonsCollections 6 链（复用 deserialization 目录）
│   └── fake_mysql.py        # 纯标准库 MySQL 握手 / 结果集 / 注入序列化字节
├── victim/
│   ├── Dockerfile           # JDK 8 + 两个版本 Connector/J + commons-collections 3.1
│   ├── VictimApp.java       # /connect 测试连接（漏洞点）+ /result 读回结果
│   └── start.sh             # 按 MODE 选驱动，避免两个 Driver 冲突
├── poc/exploit.py           # 纯标准库 PoC
├── flags/                   # l1.flag / l2.flag
└── out/                     # gadget 落地文件（挂载）
```

## 关键点

- **不是真的 MySQL**：`fake_mysql.py` 只实现握手和 `COM_QUERY` 响应，按查询类型返回带 BLOB 列的结果集。
- **列类型必须是 BLOB**：`type=0xfc`、`charset=0x3f`、flags 含 `0x80`，驱动才会把该列当二进制并尝试 `readObject()`。
- **用户名分流**：`yso8` 只在 `SHOW SESSION STATUS` 下发 payload，`yso5` 只在 `SHOW COLLATION` 下发，避免两关互相污染。
- **5.x 选 5.1.40**：`detectCustomCollations` 链在 5.1.41 起被修掉。
- **CC6 而非 CC1**：CC1 依赖 `AnnotationInvocationHandler.readObject()`，JDK 8u71 后失效；CC6 走 `HashSet/HashMap.hashCode()`，在 JDK 8 上稳定。
