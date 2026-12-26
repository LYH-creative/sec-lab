# sso-login

统一认证（CAS 风格单点登录）靶场：只给你一个登录页和 `service` 回调参数，练统一认证特有的黑盒测试路径。纯 Python 标准库，零依赖。

## 启动

```bash
cd /Users/liyuhang/代码库/靶场/sso-login
python3 server.py 8766        # 端口可省略，默认 8766
```

打开 http://127.0.0.1:8766/ ，会先跳到统一认证登录页。测试账号在页面 HTML 注释里：`guest / guest123`。

## 一键验证

```bash
python3 probe.py                             # 默认打 http://127.0.0.1:8766
python3 probe.py http://127.0.0.1:8766       # 指定目标
```

脚本按真实黑盒顺序打：识别架构 → 正常登录 → 开放重定向 → 白名单 `@` 绕过 → ST 重放 → JWT 弱密钥伪造 admin → 修复对照。

## 三个登录入口

| 入口 | service 策略 | 票据 | JWT 密钥 |
|---|---|---|---|
| `/login` | 不校验 | 可重放 | `secret`（弱） |
| `/login2` | `startswith` 前缀白名单 | 可重放 | `secret`（弱） |
| `/login3` | 严格解析 + 禁止 userinfo | 一次性 | 32 字节随机 |

同一份账号密码，换入口就能看到「同一个漏洞被堵住」的对照。

## FLAG

- L1 正常登录：`flag{sso_first_login_smoke_test}`
- L2 开放重定向：`flag{open_redirect_steals_service_ticket}`
- L3 白名单前缀绕过：`flag{allowlist_prefix_bypass_via_userinfo}`
- L4 ST 重放：`flag{service_ticket_never_consumed}`
- L5 JWT 弱密钥：`flag{weak_jwt_secret_admin_impersonation}`

## 练习手册

五关拆解 + 脚本逐行讲解 + 认知纠错 + 修复视角见 [`练习手册.md`](练习手册.md)。

## 说明

后端故意用不校验回调、前缀白名单、不销毁票据、弱签名密钥，都是漏洞成因，不是推荐写法。仅供本地授权环境练习。
