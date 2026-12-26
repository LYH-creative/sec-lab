# Swagger 未授权访问靶场

四个独立端口，纯 Python 标准库实现，不依赖 Docker / 第三方包。
只绑 `127.0.0.1`，练的是同一类配置错误的不同形态。

## 启动 / 停止

```bash
./swagger/up.sh          # 启动 4 关
python3 swagger/poc/verify.py   # 一键验证（先自己打，卡住再看）
./swagger/down.sh        # 停止
```

日志在 `swagger/.run/all.log`。

**练习手册**：`Swagger-练习手册.md` —— 全程 curl 手工打法，每步带原理和真实响应证据，
含 9 条错误推理链复盘。先看手册自己敲，卡住再看 `poc/` 里的答案脚本。

## 关卡

| 关 | 端口 | 目标 | 考点 |
|---|---|---|---|
| L1 | 19700 | 从默认文档入口找到未授权的管理员接口，调用拿 flag | Swagger UI / api-docs 默认暴露 |
| L2 | 19701 | UI 上看不到目标接口，从分组信息里找出隐藏接口 | `swagger-resources` 泄露分组 |
| L3 | 19702 | 默认路径全部失效，找到换了风格的文档入口并调用接口 | Knife4j / springdoc 非标准路径 |
| L4 | 19703 | 确认所有文档入口和敏感接口都打不开 | 修复对照（反向判据：拿不到 flag 才算过） |

## 目录

```
server.py          四关共用的 HTTP 服务，LEVELS 字典控制差异
up.sh / down.sh    起停脚本
poc/_util.py       零依赖 HTTP + flag 提取工具
poc/01~04          各关答案脚本
poc/verify.py      总验证
```

每关的 flag 格式 `SECLAB{SWAGGER_UNAUTH_L<N>_...}`，L4 的 flag 故意放在服务端但不应被取到。
