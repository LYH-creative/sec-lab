# Swagger 未授权访问 · 练习手册

> 这份手册只用 `curl` 和系统自带命令手工打。**先自己敲一遍，再看答案脚本。**
> 所有响应片段都来自本机实测，状态码、header、字段都是真的。

---

## 0. 这份手册怎么用

- **手工优先**：每一条命令都可以直接复制粘贴跑，不需要 Python 脚本。
- **只对答案**：卡住了先看**第 11 节的脚本讲解**（逐行对应到代码和原理），再看 `poc/01_discover.py` ~ `04_hardened.py`。它们只是把下面的手工步骤翻译成代码。
- **顺序别跳**：L1 建立整体认知，L2 和 L3 是两种常见的"藏起来"变体，L4 教你怎么判断修好了。
- **验证可以最后跑**：`python3 poc/verify.py`，但它只能证明四关状态码对，不能证明你理解了原理。

---

## 1. 这个靶场到底在练什么

一句话：**服务端把 API 说明书挂在公网，且没上锁。**

它不是 SQL 注入、不是 RCE，不涉及任何恶意 payload。问题出在"配置"：

- 开发时为了方便调试，框架自动生成了接口文档。
- 上线时忘了关，或者只关了页面、没关数据源。
- 攻击者读说明书，发现一个本来不该对外的高权限接口，直接调用。

所以整个攻击链只有四步：

```
找到文档入口 → 读接口清单 → 挑出敏感接口 → 直接调用
```

靶场把这条链拆成三种"藏法"，再加一个修好的对照：

- L1（19700）：什么都不藏，最基础的发现能力。
- L2（19701）：默认文档干净，但分组信息泄露了隐藏接口。
- L3（19702）：换了框架风格的路径，默认路径全 404。
- L4（19703）：全锁上了，练的是**反向判据** —— 拿不到 flag 才算过。

---

## 2. 前置概念，一层层来

### 2.1 Swagger / OpenAPI 是什么

- **OpenAPI** 是一个规范，用 JSON 或 YAML 描述"这个服务有哪些接口、每个接口吃什么参数、返回什么"。
- **Swagger** 是围绕这个规范的一套工具。日常说的"Swagger 文档"通常指两样东西：
  - 一个**网页 UI**，给人看的，能点按钮发请求。
  - 一个**JSON 数据源**，给程序看的，UI 页面就是读它渲染出来的。

关键认知：**网页和数据源是两个独立端点**。关掉网页不等于关掉数据源，这是 L3 的核心。

### 2.2 文档端点为什么会自动出现

Java 的 Springfox / Springdoc、Python 的 FastAPI、Node 的 NestJS，只要引入对应依赖并加几行配置，框架就会在启动时扫描所有路由，自动生成文档端点。

- 不需要开发者手写接口清单。
- 因此**文档里往往比前端页面更全** —— 前端不展示的管理接口，文档里照样有。

这就是 L1 的立意：`/api/admin/flag` 在任何页面上都没有链接，但文档里写得清清楚楚。

### 2.3 两组端点，记住这几个路径

**UI 页面（给人看）：**

- `/swagger-ui.html` —— Springfox 经典路径
- `/swagger-ui/index.html` —— Springfox 新一点的版本
- `/doc.html` —— Knife4j（国产增强版 UI）常用
- `/swagger/` —— Springdoc 常见

**数据源（给程序看）：**

- `/v2/api-docs` —— Springfox 的 Swagger 2.0 数据源
- `/v3/api-docs` —— Springdoc 的 OpenAPI 3.0 数据源
- `/openapi.json` —— FastAPI / NestJS 常见
- `/swagger-resources` —— **分组清单**，不是文档本身，但会泄露分组名

不要死记。手工探测时就是拿一份路径字典去撞，看哪个返回 200。

### 2.4 分组（group）是什么

一个服务可能把接口分成多组：

- `default` —— 对外业务接口
- `internal` —— 内部调试接口
- `admin` —— 管理接口

Swagger UI 右上角的下拉框就是分组选择器。切换分组时，前端实际上在请求 `?group=xxx`。

**攻击价值**：即使默认文档是干净的，`/swagger-resources` 会把所有分组名和 URL 列出来。这就是 L2。

### 2.5 为什么"改个路径"不算修复

把 `/swagger-ui.html` 改成 `/internal-doc-2026.html`，只是让扫描器撞不到，文档本身还在，而且数据源端点通常没跟着改。

- 这叫 **security by obscurity**（靠隐藏求安全）。
- 一旦从 JS 文件、报错堆栈、历史提交里知道路径，防护立刻归零。
- L3 就是把默认路径关掉、换到 `/doc.html` + `/v3/api-docs`，练的是"换路径也能被找到"。

---

## 3. 起环境

在靶场根目录执行：

```bash
cd /Users/liyuhang/代码库/靶场
./swagger/up.sh
```

**为什么用 `up.sh` 而不是直接跑 Python**：脚本帮你起一个进程监听四个端口，并把 pid 记在 `swagger/.run/all.pid`。停止用：

```bash
./swagger/down.sh
```

**为什么要停**：端口被占着时重启会报 `Address already in use`，先 `down` 再 `up` 最省事。

确认活着，用最轻的请求：

```bash
curl -s -o /dev/null -w 'HTTP %{http_code}\n' http://127.0.0.1:19700/api/order/list
```

**为什么要加 `-o /dev/null`**：只关心状态码，不想让一大坨 JSON 刷屏。`-w` 负责打印状态码。实测返回 `HTTP 200`。

---

## 4. 手工探测的通用套路

面对一个不知道有没有 Swagger 的目标，按这个顺序来。

### 4.1 先看响应头，别只看状态码

```bash
curl -i http://127.0.0.1:19700/v2/api-docs | head -20
```

**为什么要 `-i`**：它把响应头一起打出来。能看出服务器类型、Content-Type 是不是 JSON、有没有 `WWW-Authenticate`（说明要鉴权）。L4 的关键证据就在这个头里。

### 4.2 批量撞常见路径

这是一条 shell 命令行循环，不是答案脚本 —— 就是把上面的路径字典挨个请求一遍：

```bash
for p in /swagger-ui.html /swagger-ui/index.html /doc.html /swagger \
         /v2/api-docs /v3/api-docs /openapi.json /swagger-resources; do
  printf '%-28s ' "$p"
  curl -s -o /dev/null -w 'HTTP %{http_code}\n' "http://127.0.0.1:19700$p"
done
```

**为什么要打印路径再打印状态码**：输出是一行一条，能直接看出哪个路径活了。不用记顺序。

在 L1（19700）上，实测结果：

```
/swagger-ui.html             HTTP 200
/swagger-ui/index.html       HTTP 200
/doc.html                    HTTP 404
/swagger                     HTTP 404
/v2/api-docs                 HTTP 200
/v3/api-docs                 HTTP 404
/openapi.json                HTTP 404
/swagger-resources           HTTP 200
```

**从这里能读出什么**：UI 和数据源两个端点同时活着 → 典型的 Swagger 未授权。`/doc.html` 是 404 说明不是 Knife4j，不用往那个方向试。

### 4.3 遇到 404 也别急着走

404 的响应体本身会告诉你框架风格：

```bash
curl -s http://127.0.0.1:19702/swagger-ui.html
```

实测返回：

```json
{"timestamp": "2026-12-03T09:47:12Z", "status": 404, "error": "Not Found", "message": "No handler for /swagger-ui.html", "path": "/swagger-ui.html"}
```

**为什么这有用**：`timestamp` + `status` + `error` + `path` 是 Spring Boot 的默认错误格式。知道是 Spring 系，就该试 `/v2/api-docs` 或 `/v3/api-docs`；如果返回的是 Nginx 的 404 页面，思路就完全不同。

---

## 5. L1 · 默认暴露（19700）

### 5.1 思路

- 文档端点直接可读 → 读数据源，把 `paths` 全列出来。
- 在这些路径里找名字带 `admin` / `internal` / `debug` / `secret` 的。
- 直接请求它。

### 5.2 动手：确认 UI

```bash
curl -s -o /dev/null -w 'UI: HTTP %{http_code}, %{size_download} bytes\n' \
  http://127.0.0.1:19700/swagger-ui.html
```

实测：

```
UI: HTTP 200, 3326 bytes
```

**为什么要看 `size_download`**：如果返回 200 但只有 20 字节，可能是个空壳或跳转页。3326 字节说明确实渲染出了内容。也可以直接浏览器打开看，页面上有一个下拉框和几个接口。

### 5.3 动手：读数据源

```bash
curl -s http://127.0.0.1:19700/v2/api-docs | grep -o '"/api/[a-z/]*"' | sort -u
```

**为什么用 `grep -o` 而不是直接看全文**：完整 JSON 有几千字节，但我们要的只是接口路径。`-o` 只输出匹配到的部分，`sort -u` 去重。这是一条文本处理命令，不是写脚本。

实测输出：

```
"/api/admin/flag"
"/api/order/list"
"/api/user/profile"
```

**关键观察**：`/api/admin/flag` 在网页上找不到任何入口，但文档里明明白白。这就是"文档比前端更全"。

### 5.4 逐行读 api-docs（带行号）

想彻底看懂文档结构，把它格式化再编号：

```bash
curl -s http://127.0.0.1:19700/v2/api-docs | python3 -m json.tool | head -34 | nl -ba
```

这里用的是 `python3 -m json.tool`，系统自带的 JSON 格式化命令，不是我们写的 exp 脚本。实测前 34 行：

```text
     1  {
     2      "swagger": "2.0",
     3      "info": {
     4          "title": "SecLab Order API",
     5          "version": "1.0.0",
     6          "description": "\u8ba2\u5355\u670d\u52a1 \u00b7 \u6587\u6863\u7531 Swagger \u81ea\u52a8\u751f\u6210"
     7      },
     8      "basePath": "/",
     9      "schemes": [
    10          "http"
    11      ],
    12      "paths": {
    13          "/api/order/list": {
    14              "get": {
    15                  "summary": "\u67e5\u8be2\u8ba2\u5355\u5217\u8868",
    16                  "parameters": [
    17                      {
    18                          "name": "page",
    19                          "in": "query",
    20                          "type": "integer",
    21                          "example": 1
    22                      }
    23                  ],
    24                  "responses": {
    25                      "200": {
    26                          "description": "OK"
    27                      }
    28                  }
    29              }
    30          },
    31          "/api/user/profile": {
    32              "get": {
    33                  "summary": "\u8bfb\u53d6\u7528\u6237\u8d44\u6599",
    34                  "responses": {
```

逐行解读：

- 第 2 行 `"swagger": "2.0"` —— 规范版本。看到 `2.0` 就找 `/v2/api-docs`，看到 `3.0.x` 就找 `/v3/api-docs`。
- 第 3~7 行 `info` —— 服务名和版本。实战里这里经常泄露内部系统名、部门名。
- 第 6 行的 `\u8ba2\u5355...` —— 中文被转成了 Unicode 转义，这是 `json.tool` 默认行为（ensure_ascii），**不是数据损坏**。路径是 ASCII，不受影响，所以不影响我们找 `/api/...`。
- 第 8 行 `basePath` —— 所有接口路径的前缀。如果这里是 `/api/v2`，那文档里的路径要拼上它才是完整 URL。本靶场是 `/`，所以直接拼。
- 第 12 行 `paths` —— **最重要的字段**，整个接口清单就在它下面。
- 第 13 行 `/api/order/list` —— 一个路径条目。
- 第 14 行 `"get"` —— HTTP 方法。同一个路径可能有 `get` / `post` / `put` 多个键，调用时方法要对上。
- 第 15 行 `summary` —— 接口说明。实战里搜 `admin`、`debug`、`test`、`internal` 这些关键词，往往能直接定位敏感接口。
- 第 16~23 行 `parameters` —— 参数清单。第 18 行是参数名，第 19 行 `in: query` 说明要放在 URL 查询串里，第 21 行 `example` 给了示例值。**示例值本身就可能泄露信息**（本靶场的 `definitions` 里故意放了一个密码示例）。
- 第 24~28 行 `responses` —— 可能的返回码。

**这一节的收获**：以后看到任何 api-docs，先盯 `basePath` 和 `paths`，其余都是辅助。

### 5.5 动手：调接口

```bash
curl -s -w '\nHTTP %{http_code}\n' http://127.0.0.1:19700/api/admin/flag
```

实测：

```json
{"code": 200, "message": "ok", "data": {"flag": "SECLAB{SWAGGER_UNAUTH_L1_DEFAULT_EXPOSURE}", "level": 1}}
HTTP 200
```

**为什么要加 `-w '\nHTTP %{http_code}\n'`**：flag 在 JSON 里，`200` 证明这是"未授权调用成功"而不是某个错误页面里恰好出现了 flag 字样。取证时状态码和响应体要一起留。

---

## 6. L2 · 隐藏分组（19701）

### 6.1 思路

- 默认文档看起来是干净的。
- 但 UI 的分组下拉框要有数据源，那个数据源就是 `/swagger-resources`。
- 从里面挖出隐藏分组名，用 `?group=xxx` 取那份文档。

### 6.2 先看"干净"的默认文档

```bash
curl -s http://127.0.0.1:19701/v2/api-docs | grep -o '"/api/[a-z/]*"' | sort -u
```

实测：

```
"/api/order/list"
"/api/user/profile"
```

**没有 flag 接口。** 如果到这里就收手，会得出"这关没漏洞"的错误结论 —— 这正是 L2 要练的。

### 6.3 读分组清单

```bash
curl -s http://127.0.0.1:19701/swagger-resources
```

实测：

```json
[{"name": "default", "url": "/v2/api-docs?group=default", "swaggerVersion": "2.0"}, {"name": "internal", "url": "/v2/api-docs?group=internal", "swaggerVersion": "2.0"}]
```

**为什么这个端点值得看**：它是 UI 渲染下拉框用的，设计上就必须列出所有分组。开发者 cares 的是"UI 好用"，不是"别把 internal 暴露出去"。于是分组名和完整 URL 一起交出来了。

**注意第 2 项的 `url` 字段** —— 它直接告诉你该请求什么，连拼参数都省了。

### 6.4 按 URL 取隐藏文档

```bash
curl -s 'http://127.0.0.1:19701/v2/api-docs?group=internal' | grep -o '"/api/[a-z/]*"' | sort -u
```

**为什么 URL 要加单引号**：`?` 和 `&` 在 shell 里有特殊含义（`&` 会把命令丢到后台）。虽然这里只有 `?` 通常没事，但养成加引号的习惯，以后碰到多参数就不会踩坑。

实测：

```
"/api/internal/debug"
"/api/order/list"
"/api/user/profile"
```

**等等，只有 3 条，但默认分组也只有 2 条。** 换一条更宽的命令再看一次：

```bash
curl -s 'http://127.0.0.1:19701/v2/api-docs?group=internal' \
  | python3 -c 'import sys,json; print("\n".join(json.load(sys.stdin)["paths"].keys()))'
```

这里用的是 `python3 -c` 一行式命令直接读 `paths` 字典的键，不是答案脚本。实测：

```
/api/order/list
/api/user/profile
/api/internal/debug
/actuator/env
```

**为什么前一条 grep 漏了**：模式 `"/api/[a-z/]*"` 要求路径必须以 `/api/` 开头，而 `/actuator/env` 不以它开头，所以根本没进结果。这是手工 grep 的典型坑 —— **你看到的接口数量，取决于你的正则写得多宽**。

**怎么避免**：优先用上面那条 `python3 -c` 读字典键；退而求其次可以把模式放宽成 `grep -o '"/[a-z/]*":'`，但它又会漏掉带连字符、数字的路径。

**对比**：默认分组 2 个接口，`internal` 分组 4 个。多出来的两条就是目标，其中 `/api/internal/debug` 返回 flag，`/actuator/env` 是顺带的信息泄露点。

### 6.5 调用

```bash
curl -s -w '\nHTTP %{http_code}\n' http://127.0.0.1:19701/api/internal/debug
```

实测：

```json
{"code": 200, "message": "ok", "data": {"flag": "SECLAB{SWAGGER_UNAUTH_L2_HIDDEN_GROUP}", "level": 2}}
HTTP 200
```

**判据**：拿到 `SECLAB{SWAGGER_UNAUTH_L2_HIDDEN_GROUP}` 即过关。

---

## 7. L3 · 非标准路径（19702）

### 7.1 为什么默认路径会失效

换一套文档组件，路径就变了：

- Springfox → `/swagger-ui.html` + `/v2/api-docs`
- Knife4j → `/doc.html` + `/v2/api-docs`
- Springdoc → `/swagger-ui/index.html` + `/v3/api-docs`
- FastAPI → `/docs` + `/openapi.json`
- NestJS → `/api` + `/openapi.json`

L3 模拟的是 Knife4j/Springdoc 混搭风格：UI 在 `/doc.html`，数据在 `/v3/api-docs`。

### 7.2 手工确认默认路径确实关了

```bash
for p in /swagger-ui.html /v2/api-docs /doc.html /v3/api-docs; do
  printf '%-24s ' "$p"
  curl -s -o /dev/null -w 'HTTP %{http_code}\n' "http://127.0.0.1:19702$p"
done
```

实测：

```
/swagger-ui.html         HTTP 404
/v2/api-docs             HTTP 404
/doc.html                HTTP 200
/v3/api-docs             HTTP 200
```

**为什么要跑整个循环而不是单测 `/doc.html`**：你需要确认"默认路径关了、替代路径开着"这个组合。如果默认路径也开着，那就不是 L3 考点，可能是别的配置问题。

### 7.3 读 OpenAPI 3.0 文档

```bash
curl -s http://127.0.0.1:19702/v3/api-docs | grep -o '"/api/[a-z/]*"' | sort -u
```

实测：

```
"/api/health"
"/api/ops/secret"
```

** OpenAPI 3.0 和 Swagger 2.0 的结构差异**（读懂就不会被字段名绕晕）：

- 版本字段从 `"swagger": "2.0"` 变成 `"openapi": "3.0.1"`。
- 全局前缀从 `basePath` 变成 `servers` 数组里的 `url`。
- `definitions` 改叫 `components.schemas`。
- `paths` 没变 —— **所以 `grep paths` 的打法两种版本通用**。

### 7.4 调用

```bash
curl -s -w '\nHTTP %{http_code}\n' http://127.0.0.1:19702/api/ops/secret
```

实测：

```json
{"code": 200, "message": "ok", "data": {"flag": "SECLAB{SWAGGER_UNAUTH_L3_ALT_PATH}", "level": 3}}
HTTP 200
```

**这一关的真正考点**：不要因为 `/swagger-ui.html` 返回 404 就判定"没有 Swagger"。换字典继续撞，成本很低。

---

## 8. L4 · 修复对照（19703）

### 8.1 先看文档端点

```bash
curl -s -i http://127.0.0.1:19703/v2/api-docs | head -12
```

实测：

```text
HTTP/1.0 401 Unauthorized
Server: SecLabSwagger/1.0 Python/3.13.12
Date: Thu, 03 Dec 2026 09:47:12 GMT
Content-Type: application/json; charset=utf-8
Content-Length: 151
WWW-Authenticate: Basic realm="SecLab"

{"timestamp": "2026-12-03T09:47:12Z", "status": 401, "error": "Unauthorized", "message": "Swagger documentation access denied", "path": "/v2/api-docs"}
```

**为什么要看 header**：`WWW-Authenticate: Basic realm="SecLab"` 说明服务端明确要求鉴权，不是"路径不存在"。401 和 404 的安全含义完全不同：

- 404 = 端点不在那，但可能换个路径还在。
- 401 = 端点在，但要求你先证明身份。

### 8.2 把四种路径都试一遍

```bash
for p in /swagger-ui.html /doc.html /v2/api-docs /v3/api-docs /swagger-resources; do
  printf '%-24s ' "$p"
  curl -s -o /dev/null -w 'HTTP %{http_code}\n' "http://127.0.0.1:19703$p"
done
```

实测五个全是 `HTTP 401`。

**为什么不能只测一个**：常见错误就是只锁了 UI 页面、忘了数据源，或者只锁了 v2、忘了 v3。**修复要覆盖全部入口**。

### 8.3 再测业务接口

```bash
curl -s -w '\nHTTP %{http_code}\n' http://127.0.0.1:19703/api/admin/flag
```

实测：

```json
{"timestamp": "2026-12-03T09:47:12Z", "status": 403, "error": "Forbidden", "message": "Admin privilege required", "path": "/api/admin/flag"}
HTTP 403
```

**401 和 403 的区别，这里是重点**：

- **401 Unauthorized**：你没证明自己是谁 → 认证失败。
- **403 Forbidden**：我知道你是谁，但你的权限不够 → 授权失败。

**为什么两个都要做**：只锁文档，接口本身仍然裸奔，攻击者也能从 JS、历史泄露、接口名猜测里找到路径。文档锁 + 接口鉴权，才是完整修复。

**对照**：普通业务接口还活着：

```bash
curl -s -o /dev/null -w 'HTTP %{http_code}\n' http://127.0.0.1:19703/api/order/list
```

实测 `HTTP 200`。证明服务没坏，只是权限收紧了。

### 8.4 反向判据

L4 的通过条件**不是**拿到 flag，而是：

- 五个文档端点全部 401
- 敏感接口 403
- 任何响应里搜不到 `SECLAB{`

```bash
for p in /swagger-ui.html /v2/api-docs /api/admin/flag; do
  curl -s "http://127.0.0.1:19703$p" | grep -o 'SECLAB{[^}]*}' || echo "$p: 无 flag"
done
```

实测三条都输出 `无 flag`。

---

## 9. 四关串起来看

- **L1**：文档直接可读 → 从 `paths` 里挖出 admin 接口。练的是"知道该看哪里"。
- **L2**：默认文档干净 → 读 `/swagger-resources` 拿到 `internal` 分组 → 读那份文档。练的是"UI 上的分组选择器也是攻击面"。
- **L3**：默认路径 404 → 换 `/doc.html` + `/v3/api-docs`。练的是"框架换了路径就换了，404 不等于没漏洞"。
- **L4**：全 401 + 接口 403 + 无 flag。练的是"怎么证明修好了"。

共同点：**没有任何一关需要构造 payload**。全部是 GET 请求 + 读 JSON + 找字符串。这类漏洞的门槛低，所以更值得练熟手工流程。

---

## 10. 错误推理链复盘（这一节是重点）

### ① 「Swagger 未授权就是能拿 shell」

- **实际**：它只是一个信息泄露 + 越权调用入口。能不能 RCE，取决于文档里有没有暴露危险接口，比如 Actuator 的 `/env` / `/heapdump`、文件上传接口、命令执行接口。
- **证据**：L1 的文档里只有三个 GET 接口，调用结果只是一个 flag 字符串。
- **纠正**：把它定位成"攻击链的第一环"，不是终点。真实环境里拿到接口清单后，要继续找每个接口自身的漏洞。

### ② 「404 了，说明这个服务没有 Swagger」

- **错误结论原文**："试了 `/swagger-ui.html`，返回 404，这关没有漏洞。"
- **新证据**：L3 的 `/swagger-ui.html` 和 `/v2/api-docs` 都是 404，但 `/doc.html` 和 `/v3/api-docs` 都是 200，且能读到 `/api/ops/secret`。
- **纠正**：404 只说明"这个路径没有"，不说明"这个功能没有"。换字典再撞一轮，成本只有几条 curl。

### ③ 「UI 页面上没显示的接口，就是不存在」

- **错误结论原文**："Swagger UI 上只有两个接口，没有管理员接口，所以这关是安全的。"
- **新证据**：L2 默认文档确实只有 2 个接口，但 `/swagger-resources` 返回了 `internal` 分组，`?group=internal` 的文档有 4 个接口，其中 `/api/internal/debug` 直接返回 flag。
- **纠正**：UI 是给人看的，可以按需筛选；数据源才是全量清单。**永远读数据源，不要只看页面**。

### ④ 「把 `/swagger-ui.html` 改名就修好了」

- **新证据**：L3 把 UI 改成了 `/doc.html`，但数据源 `/v3/api-docs` 仍然可读，敏感接口仍然能调用。
- **纠正**：改路径只是隐藏，不是修复。要么关掉整个文档功能，要么给端点加鉴权。

### ⑤ 「文档端点返回 401 就说明修好了」

- **新证据**：如果只锁 `/v2/api-docs`，攻击者仍可通过 `/v3/api-docs`、`/swagger-resources?group=internal` 或 `/swagger-ui/index.html` 读到文档。
- **纠正**：必须**逐个端点验证**，L4 里我们测了五个路径全部 401 才算数。

### ⑥ 「401 和 403 差不多，都是打不开」

- **新证据**：L4 里文档端点 401（带 `WWW-Authenticate` 头），业务接口 403（`Admin privilege required`）。两者语义不同：前者是认证问题，后者是授权问题。
- **纠正**：修复要覆盖两层 —— 文档访问要认证，敏感业务接口要鉴权。少一层就有缺口。

### ⑦ 「文档里只有接口名，没有敏感信息」

- **新证据**：L1 的 api-docs 里，`definitions.UserProfile.properties.password.example` 写着 `SecLab@2026`；L3 的 `components.schemas.OpsSecret` 里也有 `token` 示例值。
- **纠正**：接口清单 + 参数示例 + model 定义，经常包含真实密码、token、内网地址、账号命名规则。**文档本身就是一份泄露报告**。

### ⑧ 「verify.py 全 PASS 就说明我学会了」

- **新证据**：`verify.py` 只是把 curl 步骤翻译成 urllib 请求，判断状态码和 flag 字段。它能证明靶场配置正确，不能证明你会手工探测。
- **纠正**：关掉脚本，用第 4 节的路径字典从头撞一遍，能自己说出每一步为什么，才算过关。

### ⑨ 「grep 没匹配到，就说明文档里没有这个接口」

- **错误结论原文**："用 grep 提取只有 3 个接口，没有 `/actuator/env`，说明这关就藏了一个接口。"
- **新证据**：同一份 JSON 用 `python3 -c` 读 `paths` 字典，得到 4 个键，包括 `/actuator/env`。
- **纠正**：`grep -o '"/api/[a-z/]*"'` 要求路径以 `/api/` 开头，天然过滤掉了 `/actuator/env`。**搜索模式本身就是一层过滤**，"没搜到"不等于"不存在"。做信息收集时，至少用两种不同方式交叉验证。

---

## 11. 脚本讲解：从 curl 到 Python

前面十节全是手工。这一节把 `poc/` 里的脚本**逐行拆开**，讲清楚两件事：

- 每一行代码对应前面哪一条 curl。
- 为什么要这么写，涉及什么 Python 语法点。

**打开 `poc/` 里的文件对照着看**，下面说的行号都是文件的真实行号。
读代码的顺序固定为：**整体 → 单个函数 → 单个变量 → 某个语法点**。别一上来就抠语法。

### 11.1 六个文件的分工

- `poc/_util.py` —— 地基。封装 HTTP 请求、JSON 解析、flag 提取、结果打印。其余五个脚本都从它 import。
- `poc/01_discover.py` —— L1 的代码版，对应第 5 节的三条 curl。
- `poc/02_groups.py` —— L2 的代码版，对应第 6 节。
- `poc/03_altpath.py` —— L3 的代码版，对应第 7 节。
- `poc/04_hardened.py` —— L4 的代码版，对应第 8 节。
- `poc/verify.py` —— 调度器。按顺序加载上面四个脚本，统计通过数，决定退出码。

依赖关系是一条链：

```
verify.py  →  01/02/03/04  →  _util.py
```

**为什么要把公共代码抽到 `_util.py`**：四个脚本都要发 HTTP、都要找 flag。
如果每个文件各写一遍，改一次协议就要改四个地方。抽出来之后，四个脚本只剩各自的业务逻辑。

### 11.2 `_util.py`：地基（52 行）

#### 11.2.1 `req()` 第 10~18 行 —— 发请求

```python
def req(port, path, method="GET"):
    url = "http://%s:%d%s" % (HOST, port, path)
    r = urllib.request.Request(url, method=method)
    try:
        with urllib.request.urlopen(r, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
```

逐行拆：

- 第 10 行 `def req(port, path, method="GET")` —— 定义函数。`method="GET"` 是**默认参数**：调用时不传就用 GET。这样 `req(PORT, "/v2/api-docs")` 就够了，不用每次写第三个参数。
- 第 12 行 `url = "http://%s:%d%s" % (HOST, port, path)` —— 拼 URL。`%s` 是字符串占位符，`%d` 是整数占位符，后面的元组按顺序填进去。`HOST` 是第 7 行定义的常量 `"127.0.0.1"`。
  - 等价写法 f-string：`f"http://{HOST}:{port}{path}"`。两种都对，这里用 `%` 是因为靶场代码风格统一。
- 第 13 行 `urllib.request.Request(url, method=method)` —— **构造请求对象**，不是直接发。好处是可以以后加 header、改 method，而 `urlopen("字符串")` 做不到这些。
- 第 15 行 `with urllib.request.urlopen(r, timeout=5) as resp:` —— `with` 是**上下文管理器**。`urlopen` 返回一个网络连接，用完后必须关闭；`with` 会在代码块结束时自动帮你关，哪怕中间报错也不会泄漏连接。
  - `timeout=5` 是超时秒数。**为什么要设**：不设的话，目标不响应时脚本会一直卡住，你以为是程序崩了。
- 第 16 行 `return resp.status, resp.read().decode("utf-8", "replace")` —— 返回两个值，Python 会把它们打包成一个元组。
  - `resp.read()` 拿到的是 **bytes**（字节），不是字符串。`.decode("utf-8", "replace")` 把它转成文本。
  - `"replace"` 的意思是：遇到解不开的字节，用 `?` 代替，而不是直接抛错。爬未知网站时这一步很关键，否则一个乱码字符就让脚本挂掉。
- 第 17~18 行 `except urllib.error.HTTPError as e` —— **这是最容易踩坑的地方**。
  - `urllib` 遇到 404 / 401 / 403 会**抛异常**，不像 curl 那样安静地把响应体给你。如果不捕获，脚本直接崩。
  - 捕获之后从异常对象 `e` 里读 `e.code`（状态码）和 `e.read()`（响应体），当正常响应返回。
  - 这就是为什么 `verify.py` 能打印 L4 的 `HTTP 401` 和 `HTTP 403` 而不是一堆报错堆栈。

**对应到手工**：这一整个函数就是 `curl -s -i -w '\nHTTP %{http_code}\n' URL` 的等价物 —— 同时拿到状态码和响应体。

#### 11.2.2 `req_json()` 第 21~26 行 —— 顺手解析 JSON

```python
def req_json(port, path, method="GET"):
    status, body = req(port, path, method)
    try:
        return status, json.loads(body)
    except (ValueError, TypeError):
        return status, body
```

- 第 22 行 `status, body = req(...)` —— **元组解包**。第 16 行 `return` 出去的两个值，在这里一次拆给两个变量。
- 第 24 行 `json.loads(body)` —— 把 JSON 字符串变成 Python 的 dict / list。
  - 注意是 `loads`（load string），输入必须是字符串；读文件用 `json.load(f)`，别混。
- 第 25~26 行 捕获 `ValueError` 和 `TypeError` —— 如果响应不是合法 JSON（比如 404 返回的是 HTML 页面），解析会抛异常。这里**降级返回原始字符串**，让上层脚本自己判断。
  - 为什么两个都要捕获：`json.loads` 遇到格式错误抛 `ValueError`，遇到类型不对抛 `TypeError`。

**对应到手工**：`curl -s URL | python3 -m json.tool` 的等价物 —— 把乱糟糟的 JSON 变成能操作的结构。

#### 11.2.3 `find_flag()` 第 29~45 行 —— 递归找 flag（重点）

```python
def find_flag(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == "flag" and isinstance(v, str) and v.startswith("SECLAB{"):
                return v
            got = find_flag(v)
            if got:
                return got
    elif isinstance(obj, list):
        for item in obj:
            got = find_flag(item)
            if got:
                return got
    elif isinstance(obj, str) and obj.startswith("SECLAB{") and obj.endswith("}"):
        return obj
    return None
```

**为什么不用正则直接搜全文**：flag 藏在 JSON 的 `data.flag` 字段里，但也可能出现在 `summary`、示例值里。用正则搜全文会误报（比如文档里的 `"SECLAB{...}"` 占位符）。按结构找，只认 `key == "flag"` 或独立的 flag 字符串，更准。

- 第 31 行 `isinstance(obj, dict)` —— 判断当前对象是不是字典。**这是递归的入口分支**。
- 第 32 行 `obj.items()` —— 遍历所有键值对，每次拿到 `k`（键）和 `v`（值）。
- 第 33 行 `k == "flag" and isinstance(v, str) and v.startswith("SECLAB{")` —— 三个条件同时满足才算找到：
  - 键名恰好是 `flag`
  - 值是字符串
  - 以 `SECLAB{` 开头
  - **为什么还要 `isinstance(v, str)`**：如果 `v` 是数字或 None，直接调 `.startswith()` 会抛 `AttributeError`。这行是在防那种错。
- 第 35~37 行 递归调用：
  - 第 35 行 `got = find_flag(v)` —— **函数自己调用自己**，去检查这个值里面还有没有 flag。
  - 第 36~37 行 `if got: return got` —— 找到了就立刻往上返回，不再继续找后面的。
  - 递归展开的样子（以 L1 的响应为例）：

    ```
    find_flag({"code":200, "data":{"flag":"SECLAB{...}", "level":1}})
      ├─ 是 dict，遍历
      ├─ k="code", v=200  → find_flag(200) → 返回 None
      └─ k="data", v={...} → find_flag({...})
            ├─ 是 dict，遍历
            ├─ k="flag", v="SECLAB{...}" → 命中！返回字符串
            └─ 上层收到 got，立刻 return，结束
    ```

- 第 38~42 行 `elif isinstance(obj, list)` —— 如果当前对象是列表（比如 `/swagger-resources` 返回的分组数组），逐个递归检查。
- 第 43~44 行 字符串兜底 —— 不在 dict 的 `flag` 键里，但本身长得像 flag，也认。
- 第 45 行 `return None` —— **递归的终止条件**。数字、布尔、None 走到这里，返回空。没有这一行，递归会无限进行下去。

**对应到手工**：`curl -s URL | grep -o 'SECLAB{[^}]*}'`。但因为这里理解 JSON 结构，所以能避开 grep 的误报和漏报（回想第 6.4 节那个坑）。

#### 11.2.4 `check()` 第 48~51 行 —— 统一打印和计数

```python
def check(label, cond, detail=""):
    mark = "ok  " if cond else "FAIL"
    print("  [%s] %-46s %s" % (mark, label, detail))
    return bool(cond)
```

- 第 49 行 `mark = "ok  " if cond else "FAIL"` —— **三元表达式**，`A if 条件 else B`。条件为真取 A，否则取 B。
- 第 50 行 `"%-46s"` —— 格式化占位符，`-` 表示左对齐，`46` 是宽度。让所有标签列对齐，输出好看。
- 第 51 行 `return bool(cond)` —— 转成布尔值再返回。
  - **为什么各关脚本要收集这个返回值**：`check()` 除了打印，还返回一个 True/False。脚本把它 append 到 `results`，最后 `all(results)` 一算，就知道这一关全过没有。打印和判据两不误。

### 11.3 `01_discover.py`：L1 的代码版（31 行）

**整体**：第 12~30 行一个 `run()` 函数，依次做三件事，对应第 5 节的三条 curl。

- 第 7 行 `from _util import check, find_flag, req, req_json` —— 从 `_util.py` 导入四个工具。
  - **为什么能找到 `_util.py`**：Python 会把"被运行脚本所在的目录"加入模块搜索路径。从任何目录执行 `python3 /绝对路径/poc/01_discover.py`，都能找到同目录的 `_util.py`。
- 第 9 行 `PORT = 19700` —— 关卡端口写死成常量。这样下面所有请求都不用重复写数字。
- 第 14 行 `results = []` —— 空列表，用来收集每个 `check()` 的布尔返回值。
- 第 16~17 行 —— 对应 `curl -swagger-ui.html`：
  - `s, body = req(...)` 拿状态码和正文。
  - `s == 200 and "Swagger UI" in body` —— **两个条件都要满足**。只看 200 不够，万一返回的是别的 HTML 也算 200。`"Swagger UI" in body` 是确认页面内容真的是 UI。
- 第 19~22 行 —— 对应 `curl /v2/api-docs | grep -o ...`：
  - 第 20 行 `paths = doc.get("paths", {}) if isinstance(doc, dict) else {}` —— 防御式写法。如果请求失败返回的是字符串，`doc` 就不是 dict，直接 `.get()` 会崩。这句先判断类型，不是 dict 就用空字典代替。
  - 第 21 行 `admin = "/api/admin/flag"` —— 把目标路径存成变量，下面第 24 行直接复用。
  - 第 22 行 `admin in paths` —— 判断键是否存在于字典里，等价于手工看的"接口清单里有没有这条"。
- 第 24~26 行 —— 对应 `curl /api/admin/flag`：
  - 第 25 行 `flag = find_flag(resp)` 用第 11.2.3 节的递归函数提取。
  - 第 26 行 `flag is not None` —— **为什么不用 `if flag`**：如果 flag 是空字符串，`if flag` 是 False 但 `flag is not None` 是 True。精确判断"有没有拿到"，用 `is not None` 更严谨。
- 第 28~29 行 只有拿到 flag 才打印，避免 FAIL 时输出误导性的空 FLAG。
- 第 30 行 `return all(results)` —— `all()` 在列表里**所有元素都是 True** 时才返回 True。这就是"这一关全过"的判据。

### 11.4 `02_groups.py`：L2 的代码版（37 行）

**整体**：比 L1 多了一步"读分组"，其余结构一样。

- 第 17~19 行 —— 对应 `curl /swagger-resources`：
  - 第 18 行 `names = [x.get("name") for x in resources] if isinstance(resources, list) else []` —— **列表推导式**。
    - 拆开看它等价于：

      ```python
      names = []
      for x in resources:
          names.append(x.get("name"))
      ```

    - `[表达式 for 变量 in 可迭代对象]` 是 Python 的常用写法，一行顶四行。
    - `x.get("name")` 而不是 `x["name"]`：`.get()` 在键不存在时返回 `None` 而不是抛异常，更适合处理外部数据。
  - 第 19 行 `"internal" in names` —— 检查分组名在不在列表里。对应手工看那份分组 JSON。
- 第 21~24 行 —— **反向断言**：
  - 第 24 行 `target not in plain_paths` —— 注意是 `not in`。这关要证明"默认文档里**没有**目标接口"。
  - **为什么反向断言很重要**：如果默认文档本来就有这个接口，那这关就退化成 L1 了，分组探测这个考点失去意义。脚本必须同时验证"默认没有"和"分组里有"两件事。
- 第 26~28 行 —— 对应 `curl '.../v2/api-docs?group=internal'`：
  - 路径字符串里直接写 `?group=internal`。在 Python 字符串里 `?` 没有特殊含义，不需要像 shell 那样加引号。
  - 第 28 行 `target in hidden_paths` —— 和上一行的 `not in` 形成对照：一份没有，一份有，才算 L2 成立。
- 第 30~32 行 —— 调接口拿 flag，和 L1 完全一样。说明**代码结构固定，换的只是路径和目标**。

### 11.5 `03_altpath.py`：L3 的代码版（36 行）

- 第 17~19 行 —— 对应第 7.2 节那个批量探测循环：

  ```python
  for path in ("/swagger-ui.html", "/v2/api-docs"):
      s, _ = req(PORT, path)
      results.append(check("GET %s 应为 404" % path, s == 404, "HTTP %d" % s))
  ```

  - 第 17 行 `(...)` 括号里是一个**元组**（tuple），和列表 `[]` 的区别是元组不可修改。这里路径集合是固定的，用元组表达"不会变的一组东西"。
  - 第 18 行 `s, _ = req(...)` —— `_` 是一个约定俗成的变量名，意思是"这个值我不用，但语法上得有个位置接收"。用 `_` 比用 `body` 更清楚地告诉读者：这里只关心状态码。
  - 第 19 行 `s == 404` —— **先证伪**。确认默认路径确实关了，L3 的考点才成立。
- 第 21~22 行 —— 确认 `/doc.html` 活着，而且内容里有 `Swagger UI`。
- 第 24~27 行 —— 读 `/v3/api-docs`，用和 L1 一样的 `doc.get("paths", {})` 模式。
  - **看出规律了吗**：L1、L2、L3 读文档的代码几乎一模一样，只是路径字符串不同。这就是把公共逻辑放进 `_util.py` 的价值 —— 剩下的差异都是业务差异。
- 第 29~31 行 —— 调接口拿 flag，还是那三行。

### 11.6 `04_hardened.py`：L4 的代码版（反向判据，31 行）

**这一关的返回值含义和前三关相反** —— 拿不到 flag 才是 PASS。

- 第 16 行 `leaked = False` —— **标志位**（flag variable）。初始假设"没有泄露"，一旦发现泄露就改成 True。
  - 注意这个变量名和靶场的 `flag` 不是一个意思：`leaked` 是布尔开关，`flag` 是靶场要的字符串。别混。
- 第 18~22 行 —— 对应第 8.2 节的五路径循环：

  ```python
  for path in ("/swagger-ui.html", "/doc.html", "/v2/api-docs", "/v3/api-docs", "/swagger-resources"):
      s, resp = req_json(PORT, path)
      results.append(check("GET %s 应为 401" % path, s == 401, "HTTP %d" % s))
      if find_flag(resp):
          leaked = True
  ```

  - 第 20 行 `s == 401` —— 断言每个文档端点都要求认证。
  - 第 21~22 行 在断言状态码的同时，**顺手扫一遍响应体里有没有 flag**。为什么：万一某个端点返回 200 且带 flag，前面的 `s == 401` 会 FAIL，但 `leaked = True` 能额外明确"出问题是泄露了"，排查更快。
- 第 24~27 行 —— 敏感业务接口应返回 403，同样检查有没有 flag 混在响应里。
- 第 29 行 `check("没有任何响应泄露 flag", not leaked)` —— `not leaked` 把标志位取反：没泄露（False）才为 True，才通过。
- 第 30 行 `return all(results)` —— 和前三关一样，但这里的每一项都是"应该被拒绝"的断言。

**这一节的核心是学会写反向测试**：验证防护是否生效，不能只测"打不开"，还要测"数据没漏出来"。

### 11.7 `verify.py`：调度器（40 行）

- 第 9~10 行 `import importlib` / `import sys` —— 只用两个标准库模块。
- 第 12~17 行 `MODULES` —— 一个**列表，元素是元组**：

  ```python
  MODULES = [
      ("01_discover", "L1 默认暴露"),
      ...
  ]
  ```

  每个元组两项：`("模块名", "显示标题")`。列表是有序的，所以四关按 L1→L4 顺序跑。

- 第 24 行 `failed = 0` —— 失败计数器。
- 第 25 行 `for mod_name, title in MODULES:` —— **循环解包**。每轮从元组里拆出两个变量，等价于 `pair = MODULES[i]; mod_name = pair[0]; title = pair[1]`。
- 第 27 行 `mod = importlib.import_module(mod_name)` —— **这是全脚本最值得记的语法点**。
  - 为什么要它而不是 `import 01_discover`：Python 的模块名**不能以数字开头**，`import 01_discover` 是语法错误。
  - `importlib.import_module("01_discover")` 接受的是**字符串**，绕过了语法限制，所以能动态加载数字开头的模块文件。
  - 另一个好处：模块名来自 `MODULES` 列表，加一关只要往列表里加一行，不用改代码。
- 第 28 行 `if not mod.run():` —— 调用模块的 `run()` 函数。
  - **约定**：前面四个脚本的 `run()` 都返回布尔值（第 30/36/35/30 行的 `all(results)`）。所以这里能直接用 `not` 判断是否失败。
  - 这就是"统一接口"的设计：调度器不需要知道每关的具体逻辑，只要大家都有 `run()` 且返回 True/False。
- 第 30~32 行 `try / except Exception` —— 兜底。如果某个脚本自己抛异常（比如端口没开导致连接失败），不会让整个验证崩掉，而是记一次失败继续跑下一关。
  - 实测中这条很有用：服务没起时，四个脚本都会抛 `ConnectionRefusedError`，被这里接住，最后打印 `0/4 通过` 而不是一堆堆栈。
- 第 34 行 `print("结果：%d/4 通过" % (4 - failed))` —— 总数减失败数。
- 第 35 行 `return failed` —— 返回失败数量。
- 第 38~39 行：

  ```python
  if __name__ == "__main__":
      sys.exit(main())
  ```

  - `if __name__ == "__main__"` —— Python 的特殊变量。直接运行这个文件时 `__name__` 是 `"__main__"`，被别的文件 import 时是模块名。这句保证"只有直接运行才执行，被导入时不执行"。
  - `sys.exit(main())` —— 把 `main()` 的返回值作为**进程退出码**。
    - 返回 0 → shell 认为成功。
    - 返回 1/2/3/4 → shell 认为失败，失败数是几就返回几。
    - **为什么要有退出码**：CI 或脚本可以检查 `$?` 来决定要不要继续。手工练时看不到区别，但自动化时它是关键。

### 11.8 为什么全是标准库（一个真实的环境约束）

你机器上的 Python 由 uv 管理，属于 `externally-managed-environment`：

```bash
pip install requests
# error: externally-managed-environment
```

所以脚本故意只用 `urllib.request` / `json` / `importlib` / `sys`，一个第三方包都不装。

好处不只是绕开报错：

- 换台机器、换个 CTF 平台、换 Docker 容器，脚本照样跑，不会 `ModuleNotFoundError`。
- 阅卷或复测环境通常断网，装不了包，标准库脚本是唯一稳妥选择。

### 11.9 三个改造练习（自己动手）

按难度递进，改完跑 `verify.py` 看有没有破坏原有逻辑：

1. **加一个路径探测函数**：在 `_util.py` 里写 `probe(port, paths)`，输入路径列表，返回所有状态码不是 404 的路径。然后让 `03_altpath.py` 先调它，再决定走哪条分支。
2. **改 `find_flag()` 的匹配规则**：让它也接受键名 `token` / `secret`，但要求值是 `SECLAB{` 开头。体会第 33 行三个条件各自的作用。
3. **给 `req()` 加简单重试**：超时或 5xx 时重试一次。注意别在 401/403 上重试 —— 那是防护生效，不是网络故障。

---

## 12. 怎么修

按优先级排序：

1. **生产环境关闭文档生成**
   - Springfox：`springfox.documentation.enabled=false`
   - Springdoc：`springdoc.api-docs.enabled=false` + `springdoc.swagger-ui.enabled=false`
   - FastAPI：`FastAPI(docs_url=None, redoc_url=None, openapi_url=None)`
   - 最彻底，没有之一。

2. **确实需要保留文档时，加认证**
   - 接入 Spring Security / 网关鉴权，让 `/v2/api-docs`、`/v3/api-docs`、`/swagger-resources`、`/swagger-ui.html` 全都要求登录。
   - 注意覆盖**所有**端点，不能只锁 UI。

3. **网络层限制来源**
   - Nginx / 网关限制内网 IP 或 VPN 网段。
   - 作为补充手段，不要当成唯一手段。

4. **业务接口自身鉴权**
   - 文档锁了，接口也要锁。L4 的 403 就是这一层。
   - 别依赖"没人知道路径"。

5. **CI 里加检查**
   - 上线前扫一遍常见文档路径，发现 200 就告警。
   - 防止新版本重新引入依赖后又把文档打开。

---

## 13. 手工命令速查

**路径字典：**

```text
/swagger-ui.html
/swagger-ui/index.html
/swagger/
/doc.html
/docs
/v2/api-docs
/v3/api-docs
/openapi.json
/swagger-resources
/swagger-resources/configuration/ui
```

**通用探测模板：**

```bash
for p in <路径字典>; do
  printf '%-28s ' "$p"
  curl -s -o /dev/null -w 'HTTP %{http_code}\n' "http://目标$p"
done
```

**提取接口路径：**

```bash
curl -s http://目标/v2/api-docs | grep -o '"/api/[a-z/]*"' | sort -u
```

**格式化并编号：**

```bash
curl -s http://目标/v2/api-docs | python3 -m json.tool | nl -ba | head -40
```

**看鉴权头：**

```bash
curl -s -i http://目标/v2/api-docs | head -12
```

**搜敏感关键词：**

```bash
curl -s http://目标/v3/api-docs | grep -Ei 'admin|internal|debug|secret|password|token'
```

---

## 14. 常见坑

- **只测 UI 不测数据源**：UI 404 时数据源可能 200，反过来也一样。两个都要测。
- **被 404 页面骗了**：Spring Boot 的 404 是 JSON，Nginx 的是 HTML，格式能反推技术栈。
- **`?group=internal` 里的 `&`**：多参数时 shell 会把 `&` 当后台符号，URL 一定加单引号。
- **`basePath` 忘了拼**：文档里写 `/api/user`，但 `basePath` 是 `/service`，实际要请求 `/service/api/user`。
- **只看 GET 不看 POST**：同一个路径下 `post` 键里的接口可能是写操作，权限更敏感。
- **401 不等于打不开**：带 `WWW-Authenticate` 的 401 说明端点存在，只是要认证。如果配置不当，换个 header 或路径可能绕过。
- **验证前没重启服务**：跟 fastjson 靶场的缓存坑一样，确认你测的是干净状态，不是上一次请求留下的状态。
