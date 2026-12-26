# DNS 重绑定靶场

> 完整讲解见 [`DNS重绑定-练习手册.md`](DNS重绑定-练习手册.md)：纯手工 curl / DNS 查询解法、
> PoC 脚本逐层拆解、三条错误推理链对照、修复方案与边界。

**已并入根编排**：`./lab.sh up` 会一并启动本靶场（服务名 `dns-rebind-dns/victim/internal`，
网段 10.88.5.0/24）。下面的独立 `up.sh` 仅供单独调试——**不要和根编排同时起**，
容器名相同会冲突。从根编排切到独立模式前先
`docker compose -f ../docker-compose.yml down dns-rebind-dns dns-rebind-victim dns-rebind-internal`。

补的是面经里「DNS 重绑定知道吗」这一问。核心模型：恶意权威 DNS 对同一域名
先返回公网 IP（过守卫校验），TTL=0，第二次返回内网 IP（真正连接时打进去）。

## 快速开始

```bash
./up.sh                         # 起三容器 + 构建
python3 poc/verify.py           # 一键回归，五个 flag 全过
docker compose -f compose.yml down
```

## 关卡

| # | 考点 | flag |
|---|---|---|
| L1 | 直接查 TXT 记录 | `FLAG{dns_l1_txt_ttl0_2026}` |
| L2 | 守卫拦字面量内网 IP（对照组） | `FLAG{dns_l2_guard_block_2026}` |
| L3 | 两次解析的 TOCTOU 打穿 SSRF 守卫 | `FLAG{dns_l3_toctou_ssrf_2026}` |
| L4 | Host 头保留域名 → 同源校验形同虚设 | `FLAG{dns_l4_same_origin_2026}` |
| L5 | pin IP 修复版，重绑定失效 | `FLAG{dns_l5_pinned_fix_2026}` |

## 入口

- `127.0.0.1:19500` victim（SSRF 守卫）
- `127.0.0.1:19553/udp` 恶意 DNS
- `127.0.0.1:19581` DNS 控制口（`/state` `/reset`）

## 关键文件

- `dns/dns_server.py` —— 手搓 DNS 报文，A 记录按查询次数切换，TTL=0
- `victim/victim.py` —— 漏洞版 `/fetch` 与修复版 `/fetch_safe` 直接对照
- `victim/internal.py` —— 内网服务，L4 检查 Host 头

## 安全声明

只绑 `127.0.0.1`，DNS 服务器是最小实现（只处理 A/TXT），仅用于本地学习。
