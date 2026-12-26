# JS 原型链污染靶场

> 完整讲解见 [`原型链污染-练习手册.md`](原型链污染-练习手册.md)：逐关手工 curl 解法、
> PoC 脚本逐层拆解、三条错误推理链对照、修复方案与边界。

**已并入根编排**：`./lab.sh up` 会一并启动本靶场（服务名 `prototype-pollution`，
网段 10.88.6.0/24）。下面的独立 `up.sh` 仅供单独调试——**不要和根编排同时起**，
容器名相同会冲突。从根编排切到独立模式前先
`docker compose -f ../docker-compose.yml down prototype-pollution`。

补的是面经里「JS 原型链污染」这一问。核心模型：递归 merge 遇到可控的
`__proto__` key，把属性写进 `Object.prototype`，所有对象都继承。

## 快速开始

```bash
./up.sh                         # 起容器（显式网段 10.88.6.0/24）
python3 poc/verify.py           # 一键回归，五个 flag 全过
docker compose -f compose.yml down
```

## 关卡

| # | 考点 | flag |
|---|---|---|
| L1 | `__proto__` 污染 + 探测 | `FLAG{pp_l1_proto_polluted_2026}` |
| L2 | 继承的 `isAdmin` 导致权限绕过 | `FLAG{pp_l2_admin_bypass_2026}` |
| L3 | `constructor.prototype` 绕过 `__proto__` 黑名单 | `FLAG{pp_l3_constructor_bypass_2026}` |
| L4 | 配置对象从原型链继承 cmd → 命令执行 | `FLAG{pp_l4_config_hijack_rce_2026}` |
| L5 | `Object.create(null)` + key 白名单修复 | `FLAG{pp_l5_patch_works_2026}` |

## 入口

`http://127.0.0.1:19510/`

主要端点：`POST /api/merge`（漏洞版）、`/api/merge-filtered`（半吊子过滤）、
`/api/merge-safe`（修复版）、`GET /api/probe?key=`、`/admin`、`/api/diag`、
`/api/state`、`/reset`。

## 关键文件

`app/server.js` 单文件，三个 merge 函数并排可直接对照。零 npm 依赖。

## 安全声明

只绑 `127.0.0.1`，L4 的命令执行是教学简化模型（配置继承 + execSync），
不是真实 EJS/lodash 利用链。仅用于本地学习。
