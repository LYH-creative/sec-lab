# login-no-creds

一个「没有账号密码的登录页」靶场，用来演示零凭据下黑盒测试登录框的完整思路。纯 Python 标准库，无依赖。

## 启动

```bash
cd /Users/liyuhang/代码库/靶场/login-no-creds
python3 server.py 8765        # 端口可省略，默认 8765
```

打开 http://127.0.0.1:8765 ，看到的就是一个孤零零的登录框。

## 一键探测

```bash
python3 probe.py              # 默认打 http://127.0.0.1:8765
python3 probe.py http://127.0.0.1:8765   # 指定目标
```

会依次打印信息收集、报错探测、万能密码、用户枚举、弱口令尝试的真实响应。

## 进阶：布尔盲注关卡

首页底部有 `hardened login (beta)` 链接，指向 `/blind`。这关把 SQL 报错吞了，
登录成功/失败只回 `Login successful` / `Login failed`，页面没有任何回显位。
万能密码能登录，但 flag 不在响应里——它藏在 `secret` 表中。

```bash
python3 blind.py              # 布尔盲注，逐字符恢复 secret
```

原理：注入 `admin' AND (条件) -- `，把「登录成功与否」当成布尔 oracle，
先用 `length()` 二分出长度（37），再用 `unicode(substr(...))` 逐字符二分。
实测 270 次请求恢复出 `flag{b00lean_bl1nd_0ne_b1t_at_a_t1me}`。

反向判据：`' OR '1'='1' -- ` 打 `/blind` 只回 `Login successful`，拿不到 flag。

## 五条线索（对应 probe.py 五步）

- 首页 HTML 注释泄露测试账号
- `robots.txt` 指向 `/backup.sql`
- 单引号触发 SQL 报错回显
- `' OR '1'='1' -- ` 万能密码绕过
- 「用户不存在」与「密码错误」响应差异可做枚举

FLAG：

- 基础关（`/login`）：`flag{no_creds?_just_test_the_login}`
- 盲注关（`/blind`，需逐位读）：`flag{b00lean_bl1nd_0ne_b1t_at_a_t1me}`

## 说明

后端故意用字符串拼接 SQL（sqlite3），是漏洞成因，不是推荐写法。仅供本地授权环境练习。
