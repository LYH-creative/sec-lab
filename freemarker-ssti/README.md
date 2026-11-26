# FreeMarker 模板注入练习靶场

一个本地可跑的 SSTI 靶场，跑的是**真正的 FreeMarker 2.3.32**（不是模拟引擎）。
从 `${7*7}` 探测开始，一路打到 `?new` 实例化 `Execute` 命令执行、
字符串拼接绕过黑名单、写落地 FTL shell，最后给一关能力收窄的修复对照。

配套详细教程：`docs/FreeMarker-模板注入练习手册.md`（844 行，含逐关原理、
纯手工 curl 解法、7 个脚本逐行拆解、4 条错误推理链反证、真实漏洞链对照）。

## 快速开始

```bash
cd ~/代码库/靶场
./freemarker-ssti/up.sh                         # 构建 + 启动 + 就绪检查
python3 freemarker-ssti/poc/verify.py           # 一键回归，四个 flag + 修复对照全过
docker compose -f freemarker-ssti/compose.yml down   # 停
```

单独打某关：

```bash
python3 freemarker-ssti/poc/01_probe.py         # L1 探测
python3 freemarker-ssti/poc/01b_file_read.py    # L1 读文件
python3 freemarker-ssti/poc/02_rce.py           # L2 RCE
python3 freemarker-ssti/poc/03_bypass.py        # L3 绕过
python3 freemarker-ssti/poc/04_persist.py       # L4 落地 shell
python3 freemarker-ssti/poc/05_patched.py       # L5 修复对照
```

## 端口与关卡

- `19380` vuln：`UNRESTRICTED_RESOLVER` + `?api` 开。L1 探测/读文件、L2 RCE、L4 写 shell
- `19381` filtered：同 vuln，但输入先过关键字黑名单。L3 绕过
- `19382` patched：`ALLOWS_NOTHING_RESOLVER` + `?api` 关。L5 修复对照

四个 flag 在容器 `/flag_l1` ~ `/flag_l4`，由 `flags/` 只读挂载。

## 入口与漏洞点

`GET /render?name=guest&template=<FTL 源码>`

`Main.java` 里把 `template` 参数字符串拼进模板源码：

```java
String tpl = "Hello " + name + ", " + effective + "!";
Template template = new Template("dynamic", new StringReader(tpl), cfg);
template.process(data, out);
```

所以传进去的就是模板代码本身——`${...}` 会求值，`<#...>` 会执行。
传 `${7*7}` 得 `49`；传 `<#assign ex="...Execute"?new()>${ex("id")}` 直接命令执行。

**payload 不要自己套模板外壳**——服务端已经把输入放在 FTL 源码位置了。

## 核心设计

**危害上限由 resolver 决定，不是由过滤字符决定。** 三种 mode 的差异只有两行配置：
`newBuiltinClassResolver` 和 `?api` 开关。vuln 允许 `?new` 实例化任意类，
`freemarker.template.utility.Execute` 实现 `TemplateMethodModel`，于是模板可控处
等价于命令执行；patched 用 `ALLOWS_NOTHING_RESOLVER` 让 `?new` 一律拒绝，
同时关掉 `?api` 堵住反射路径。

**L3 练的是「不同抽象层」的绕过。** 黑名单删的是连续字符串（类名、`cat`、`/flag`），
FTL 的字符串 `+` 拼接在语义层把类名拼回来。黑名单故意**不删 `?new`**——它是 FTL
语法，删了会让 payload 从语法层失效，反而练不到拼接绕过这个点。

**L4 的持久化用真文件落地。** 用 `Execute` 执行 `sh -c` 把一段恶意 FTL 写到
`webroot/shell.ftl`，访问该文件时服务端把它当模板再渲染一次，等价于 JSP 容器
执行 webshell。落地文件可反复触发，参数过滤管不到。

## 踩过的坑（都是本机实测）

- `javac` 报 `cannot find symbol: TemplateClassResolver`——它在 `freemarker.core`
  包，不是 `freemarker.template`。
- `Execute` 的 `exec(List)` 只取**第一个参数**传给 `Runtime.exec(String)`，后面参数
  全忽略。传 `ex("sh","-c",cmd)` 会启动一个读 stdin 的交互式 `sh`，请求直接卡死超时。
  正确做法是把整条命令塞进**一个字符串**。
- `Runtime.exec(String)` 按空白分词，不支持管道和重定向；命令里的空格要用
  `${IFS}` 系技巧代替。但 `${IFS}` 默认是「空格+tab+换行」三个字符，`echo` 后跟
  换行会让 `sh` 报 `Syntax error: newline unexpected`。必须用 `${IFS%??}` 只取空格。
- FTL 字符串里的 `${` 会被当插值先算掉，要写出字面 `${IFS%??}`，得用
  `"$" + "{IFS%??}"` 拼接。
- **重定向符 `>` 后面绝对不能插 IFS**：shell 解析重定向时不做变量展开后的重新分词，
  `-d>${IFS%??}/app/...` 会把展开出的空格当成文件名一部分，路径变成
  `" /app/webroot/shell.ftl"`（带前导空格），报 `cannot create ... Directory nonexistent`。
  正确写法是 `-d>/app/...` 直接接路径，IFS 只用在 `echo` 和 `base64` 的参数位置。
  这个坑曾导致 L4 假阳性：手工 `docker exec` 留下的文件让脚本看起来通过了，
  实际上 payload 自己从没写成功过——务必先删掉落地文件再回归。
- 黑名单最初删了 `?new`，导致 `?new()` 变成 `()`、payload 从语法层崩掉，
  绕不过去也看不出问题在哪。改成只删类名和命令关键字后才体现「拼接绕过」。

## 边界

所有端口只绑 `127.0.0.1`，别改成 `0.0.0.0`。L2/L3/L4 的 payload 是真能在容器里
执行命令、往磁盘写文件的——仅在你自己机器上练，不要放进多人可访问的网络。
