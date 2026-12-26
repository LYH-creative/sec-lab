# 多 Agent 代码审计 + 自动打点 —— 实验报告

日期：2026-12-08
项目路径：`/Users/liyuhang/代码库/靶场/ai-audit-agents/`

## 一、来源与目标

起因是一篇金蝶安全工程（AI 方向）一面面经，13 道题里第 8/9/10/11 题集中在"大模型 + 代码审计 + 多 agent"：

- 第 8 题：怎么用大模型做代码审计，提示词怎么设计
- 第 9 题：怎么解决大模型幻觉
- 第 10 题：多 agent 之间怎么传递信息，怎么做到全自动化打点
- 第 11 题：怎么优化 loop 流程

目标不是写思路，而是做一个**端到端能跑通、每一步都有实证**的最小实现，把四道题变成可以当面讲的东西。

## 二、架构设计

### 2.1 整体链路

```
Agent A (Scout)   读源码，定位 sink，反推可访问的 URL 和参数
      ↓ a_findings.json
Agent B (Payload) 按漏洞类型生成候选 payload
      ↓ b_payloads.json
Agent C (Verify)  发真实 HTTP 请求，用响应特征判定是否打穿
      ↓ c_results.json
   编排器：去重 / 预算 / 终止 / 失败回退
```

### 2.2 三个 agent 的职责

**Agent A — 静态审计**

- 正则扫四类 sink：`os.popen`、`subprocess.*`、`open(`、`.execute(`
- 从 sink 行往上找所在函数（含类方法），往下找到下一个 `def` 作为函数体边界
- 从函数体提取 HTTP 参数名；没有显式 `request.args.get` 时，从 sink 调用本身推断变量名
- 若配置了 LLM，把源码片段交给模型判断"输入是否用户可控"，但程序先做 grounding：sink 行号、函数名、路由映射必须真实存在，否则不采纳

**Agent B — payload 生成**

- 本地模板覆盖命令注入、任意文件读、SQLi 三类
- 上一轮失败样本作为 feedback 喂回，生成变异版本（换编码、换语法）
- 接了 LLM 就由模型产出 JSON 数组，解析失败自动回退模板

**Agent C — 真实验证**

- 只用真实 HTTP 响应判定，模型不参与
- 命令注入看 `uid=` / `PWNED`；文件读看 passwd 的 root 行；SQLi 看返回行数是否 ≥3
- 这是抑制幻觉的根本手段：模型只提假设，事实由程序验证

### 2.3 消息传递

agent 之间不共享内存，全部通过 `pipeline/round_N/` 下的 JSON 文件交换，每条消息带 agent 名、轮次、UTC 时间戳。好处：

- 中间结果落盘，幻觉可追溯
- 任何一个 agent 挂了可以从磁盘续跑
- 面试时可以直接展示"agent 之间怎么传信息"

### 2.4 loop 优化四条规则

1. Agent A 只在第一轮跑 —— 源码没变就不重复喂模型
2. payload 用 SHA256 指纹去重 —— 不重复打同一个
3. 已确认的 finding 直接跳过 —— 打穿即收手
4. 轮次预算上限 —— 绝不无限循环

## 三、原理讲解

### 3.1 代码审计的三个地基：source、sink、污点链

理解"为什么 A 扫出 11 个误报"，得先分清三个词。

**source（输入源）**：用户能控制的数据进入程序的地方。

```
HTTP 请求参数 / 请求头 / Cookie / 上传文件名 / 环境变量
```

**sink（危险汇聚点）**：一旦脏数据流到这里就会出事的函数。

```
os.popen() / subprocess.*     → 命令注入
open(path)                    → 任意文件读/写
cursor.execute(sql)           → SQL 注入
```

**污点链（taint chain）**：从 source 到 sink 的完整传播路径。

```
source                     传播                    sink
params.get("host")  ──→  host 变量  ──→  "echo " + host  ──→  os.popen(...)
   用户可控               没过滤               拼进命令          执行
```

**漏洞成立的充要条件是这条链完整**，不是"代码里出现了 sink"。看靶子里那两个对照：

- `/ping?host=; id` —— 链完整：参数来自 HTTP、没过滤、拼进命令 → 真漏洞
- `rules.py:341` 的 `open(path)` —— 链断了：`path` 来自规则目录配置，不是 HTTP 输入 → 误报

**代码落点**：Agent A 现在只做了 sink 定位（`SINK_PATTERNS` 正则），没有做 source 识别和污点传播分析。这就是 11/11 误报的根本原因，不是正则写得不够多。

### 3.2 为什么正则判不了"可控性"

正则匹配的是**字符串形状**，不理解变量从哪来。

```python
# 正则眼里这两行长得几乎一样
self._fh = open(path, "a", encoding="utf-8")     # path 来自日志目录配置
with open(path, "r", encoding="utf-8-sig") as fh: # path 来自规则目录配置
```

要判断可控性，得回答三个正则答不了的问题：

1. `path` 这个变量是在哪赋值的？
2. 赋值来源是常量、配置，还是请求参数？
3. 中间有没有经过白名单、转义、`int()` 这类净化？

这属于**数据流分析**的范畴。工业界用 CodeQL、Tabby 这类工具做，本质是建控制流图 + 数据流图，沿图追踪变量。我们的 A 没做这一步，所以它只能报"这里有 sink"，不能报"这里有漏洞"。

**这就是为什么面经第 8 题问"怎么用大模型做代码审计"** —— 让模型读上下文做语义判断，Cost 比建完整数据流图低得多。但模型会幻觉，所以后面还得有 grounding 和真实验证。

### 3.3 多 agent 为什么用文件传信

三个 agent 之间的数据交换，没有用全局变量，而是写 JSON 文件：

```
a_findings.json  →  b_payloads.json  →  c_results.json
```

这么做有四个理由：

- **解耦**：A 不需要知道 B 是规则还是模型生成的。只要输出格式一致，换实现不影响别人。
- **可追溯**：每一条消息都带轮次和时间戳。模型说了什么、程序信了什么，事后能一帧一帧复盘 —— 这是幻觉治理的前提。
- **可恢复**：进程挂了，磁盘上的消息还在，传 `--resume` 就能接着跑。
- **可展示**：面试时直接打开文件给人看"agent 之间就是这么传信息的"，比画图有说服力。

代价是磁盘 IO，但这个体量下可以忽略。**代码落点**：`Bus.write()` / `Bus.read()` 就是全部的消息总线实现。

### 3.4 loop 为什么会失控，怎么收敛

一个"自动打点"的循环，如果只有 `while True`，会出三种失控：

- B 反复生成同一个 payload，C 反复打同一个点
- 已经打穿的漏洞还继续打
- 某个 payload 一直失败，B 原地重试同一个，永远出不来

项目里四条规则对应四种收敛手段：

1. **预算**：`MAX_ROUNDS` 限制最大轮次，到点强制停
2. **去重**：payload 用 `sha256(endpoint|param|value)` 做指纹，见过就不再生成
3. **终止条件**：所有可打 finding 都确认后 `break`，实测第一轮就触发了
4. **失败回退**：失败样本喂回 B，下一轮换语法/编码，不原地重试

**代码落点**：`main()` 里的循环和终止判断，`payload_key()` 指纹函数，`MUTATIONS` 变异模板。

### 3.5 幻觉从哪来，怎么压

大模型的本质是"预测下一个 token"，它不查事实，只会编出**看起来合理**的文本。所以会出两类幻觉：

**格式幻觉** —— 让它输出 JSON，它回了一段解释文字或套了 ```json 代码块。

对策：`extract_json()` 剥掉代码块、截取第一个 `[` 到最后一个 `]`；解析失败就回退到本地模板，不让整个流程崩。

**事实幻觉** —— 编造不存在的行号、函数名、URL。

对策：grounding。程序先从源码里真实定位 sink 行号、函数名、路由映射，这些值已经锁死；模型只回答"这个输入是否可控"这个判断题，没法凭空造事实。

**最关键的一层：判定外置。** Agent C 完全不问模型"打穿了吗"，而是真的发 HTTP 请求，看响应里有没有 `uid=`、有没有 passwd 的 root 行、SQL 返回几行。模型只提假设，程序给结论 —— 这样即使模型幻觉了，也不会产生假的战报。

**代码落点**：`LLMClient.complete()` 失败返回 None，`extract_json()`，`ScoutAgent._ask_llm()` 的 grounding 约束，`judge()` 的响应特征判定。

### 3.6 为什么验证要看响应特征，不看状态码

一个常见的错误认知："HTTP 200 就是打穿了"。

看靶子的实际行为：

```
GET /user?id=1         → 200，返回 1 行（正常）
GET /user?id=1 OR 1=1  → 200，返回 3 行（注入成功）
```

两个都是 200，状态码根本区分不了。所以 `judge()` 用的是**业务层面的客观证据**：

- 命令注入：响应体里出现 `uid=` 或 `PWNED` —— 命令真的执行了
- 文件读取：出现 passwd 的 root 行 —— 文件真的读到了
- SQL 注入：返回行数 ≥3 —— 查询逻辑真的被改了

每条证据都能贴出真实响应片段（`c_results.json` 的 `snippet` 字段）。这叫**可证伪的判定**：别人能拿同样的响应复核你的结论。

## 四、面经题目对应

| 题号 | 考点 | 项目里的对应实现 |
|---|---|---|
| 8 | 大模型代码审计 / 提示词 | A/B 的 `_ask_llm()`，结构化 JSON 输出 + 失败回退 |
| 9 | 幻觉解决 | grounding 校验 + Agent C 真实 HTTP 判定 |
| 10 | 多 agent 传信 / 全自动化 | 磁盘 JSON 消息总线，三个 agent 无共享内存 |
| 11 | loop 优化 | 四条规则，实测第一轮全打穿后立即终止 |

## 五、实测结果

### 4.1 靶子全流程（本地规则模式）

```
[setup] LLM 增强：关闭（本地规则模式）
[setup] 靶子已启动

===== 第 1 轮 =====
[A] 审计出 3 个可疑入口：
    - /ping?host=  (command_injection, 第 57 行)
    - /read?file=  (path_traversal, 第 63 行)
    - /user?id=  (sql_injection, 第 71 行)
[B] 生成 10 个 payload（累计去重 10 个）
    HIT  /ping?host=; id            响应中出现命令执行回显
    HIT  /ping?host=| id            响应中出现命令执行回显
    HIT  /ping?host=; echo PWNED    响应中出现命令执行回显
    HIT  /ping?host=$(id)           响应中出现命令执行回显
    HIT  /read?file=/etc/passwd     响应中出现 passwd 的 root 行
    HIT  /user?id=1 OR 1=1          查询返回 3 行（正常应为 1 行）
    HIT  /user?id=0 OR 1=1          查询返回 3 行（正常应为 1 行）
    HIT  /user?id=1 OR 1=1 --       查询返回 3 行（正常应为 1 行）

[stop] 第 1 轮已全部确认，提前终止
"rounds": 1, "findings": 3, "payloads_tried": 10, "confirmed_count": 3
```

8 个 HIT 覆盖 3 类漏洞，第一轮全部确认后提前终止，没有空转。

### 4.2 拿 Agent A 扫真实项目 waf-lab

用户提出"你试一下"，于是把 A 指向 `/Users/liyuhang/代码库/waf-lab`。

```
[scan] LLM 增强：关闭，待扫描文件 22 个
[scan] 共定位 11 个 sink：
  e2e_test.py:180  path_traversal  in main()  param=WAF_LOG
  e2e_test.py:193  path_traversal  in main()  param=WAF_LOG
  live_sqli_chain_probe.py:58  path_traversal  in probe()  param=p
  live_sqli_probe.py:57  path_traversal  in records_for_ua()  param=p
  test_audit_robust.py:73  path_traversal  in test_keep_days_off_by_default()  param=old
  test_audit_robust.py:88  path_traversal  in test_keep_days_explicit()  param=path
  test_audit_robust.py:114  path_traversal  in test_dir_failure_falls_back_to_stdout()  param=blocker
  test_audit_robust.py:151  path_traversal  in test_read_records_skips_broken_lines()  param=path
  audit.py:129  path_traversal  in _open_for_today()  param=path
  audit.py:258  path_traversal  in read_records()  param=path
  rules.py:341  path_traversal  in load_rule_file()  param=path
```

逐个读上下文核实来源：

- `rules.py:341` 的 `path` 来自规则目录配置
- `audit.py:129` 的 `path` 是 `os.path.join(self.log_dir, ...)`
- `audit.py:258` 读审计日志
- 其余 7 个是 `tools/` 下的测试脚本

**11 个全是误报，没有一处输入来自 HTTP 用户可控。**

### 5.3 接真 LLM 后：11 个误报全部筛掉

用 DeepSeek（`deepseek-chat`，OpenAI 兼容接口）实测同一份 waf-lab：

```
[scan] LLM 增强：开启，待扫描文件 22 个
[scan] 共定位 11 个 sink，判定可利用 0 个：
  [DROP] audit.py:129    reason=路径由 datetime.now() 生成的日期和固定 log_dir 拼接而成，不包含任何 HTTP 请求输入
  [DROP] rules.py:341    reason=该函数仅接收本地文件路径参数，代码中没有任何 HTTP 请求参数传入的迹象
  [DROP] test_audit_robust.py:73  reason=这是单元测试代码，路径由测试固定构造，不来自 HTTP 请求参数
  [DROP] live_sqli_chain_probe.py:58  reason=qs 经 urllib.parse.quote 全量编码后拼入本地探测请求路径，无法构造路径穿越
```

模型不仅判对了，理由还落到了具体机制上（日期拼接、固定目录、`quote` 全量编码、单元测试构造）。11 个全部 DROP，可利用 0 个 —— 与 4.2 节人工逐条核实的结论一致。

### 5.4 对照实验：真漏洞不被误杀

筛掉全部误报还不够，得证明模型不会把真漏洞一起干掉。拿靶子跑 LLM 模式：

```
[setup] LLM 增强：开启 (deepseek-chat)
[A] 审计出 3 个可疑入口（全部判定 exploitable=true）
[B] 生成 19 个 payload（本地模板 10 + 模型生成 9）
    HIT  /ping?host=; id          响应中出现命令执行回显
    HIT  /read?file=/etc/passwd   响应中出现 passwd 的 root 行
    HIT  /user?id=1 OR 1=1        查询返回 3 行（正常应为 1 行）
    ... 共 9 个 HIT
[stop] 第 1 轮已全部确认，提前终止
"confirmed_count": 3
```

**两组实验合起来才有说服力**：误报样本 11 个全 DROP，真漏洞样本 3 个全 KEEP。模型确实具备区分"输入是否用户可控"的语义判断能力。

另一个有价值的发现：模型生成的 payload 里有几条是错的 ——

```
miss /user?id=1' OR '1'='1              # 数字型参数，引号型注入无效
miss /user?id=1; WAITFOR DELAY '0:0:5'-- # SQL Server 语法，靶子是 SQLite
```

这些幻觉 payload 全被 Agent C 用真实响应判成 miss，没有混进最终战报。这实证了 3.5 节的设计：**模型会错，但判定外置挡得住。**

注意：API key 只在命令行环境变量里使用，没有写入任何项目文件。

## 六、认知纠错：完整错误推理链

### 错误 1：参数提取跨到隔壁函数

错误结论原文："在函数体（最多往下 8 行）里找用户输入的参数名"。

现象：扫靶子得到 `/ping?file=`、`/read?id=`、`/user?x=` —— 参数全部错位。
根因：`ping_handler` 函数体很短，往下 8 行已经跨进下一个函数，取到隔壁的参数。
修正：从 def 行往下找到下一个 def 作为真实函数体边界。

### 错误 2：已存在目录的 mkdir 报错

现象：`FileExistsError: [Errno 17] EEXIST: pipeline/round_1`。
根因：沙箱 shim 对 `mkdir(exist_ok=True)` 的处理有偏差，目录已存在时仍抛错。
修正：改成 `if not folder.exists(): folder.mkdir()`。

### 错误 3：macOS 的 passwd 特征照搬 Linux

错误结论原文："响应中出现 `/etc/passwd` 的 root 行，判定条件 `root:x:0:0`"。

现象：`/read?file=/etc/passwd` 连续 miss，但直接调 handler 能看到 `root:` 在第 339 字符。
根因有两层：

- 靶子原先只截 200 字节，根本到不了 root 行
- macOS 的 root 行是 `root:*:0:0`，不是 Linux 的 `root:x:0:0`

修正：截断改成 2000 字节，判定用正则 `root:[^:]*:0:0:`。
期间还犯了一次错：正则多写了一段 `[^:]*:`，变成五字段匹配，仍然 miss，再次查真实行才修正。

### 错误 4：A 扫 WAF 零发现 —— 路由依赖

错误结论原文："如果 func 不在 routes 里就跳过"。

现象：扫 `normalize.py`、`rules.py` 等 5 个核心模块，全部 0 finding。
根因：这条过滤是为靶子设计的，WAF 项目没有 `ROUTES` 表。
修正：改成 `routes.get(func)`，无映射时 endpoint 为 None，只报告不自动打；PayloadAgent 里跳过无 endpoint 的 finding。

### 错误 5：放开路由后仍零发现 —— 不匹配类方法

现象：放开路由依赖后依然 0 finding。
根因：`FUNC_RE = ^def` 只认顶层函数，WAF 的 sink 全在类方法里（缩进的 def）。
修正：改成 `^[ \t]*def`；同时给参数提取加从 sink 调用推断变量名的 fallback。

### 错误 6：`param=self` 与 `opener.open()` 误伤

现象：`audit.py:148` 提取出 `param=self`（实际是 `open(self._path, ...)`）；`loadgen.py:186` 的 `opener.open(req)` 被当成文件读。
根因：fallback 正则简单取调用括号里第一个标识符；`\bopen\s*\(` 会匹配 `opener.open(` 里的 `open(`。
修正：`param == "self"` 时跳过；open 的正则加负向后瞻 `(?<!\.)\bopen\s*\(`。12 个 sink 降到 11 个。

### 错误 7：第二次跑演示变空

现象：回归测试时默认流程生成 0 个 payload，报告 `confirmed_count: 0`。
根因：`state.json` 还留着上一次的 `seen_payloads` 和 `confirmed`，全都命中去重。
修正：默认每次重置 state，显式传 `--resume` 才续跑。

### 教训

标注"实测"前必须真的跑一遍拿输出。这七处没有一处是靠推测蒙对的，全部是跑失败后查真实响应、真实源码、真实报错修的。用户明确不接受猜测式结论。

## 七、结论

**纯正则只找 sink 在哪，回答不了输入是不是用户可控。** 真实项目误报率 100%（11/11）。这就是面经第 8 题"用大模型做代码审计"的必要性——补语义判断这一层。

但大模型自己会幻觉，所以整套设计里它只负责提建议：

- Agent A 做 grounding，模型说的行号/函数名/路由必须真实存在
- Agent C 用真实 HTTP 响应判定，模型不自报战果
- 结构化 JSON 输出 + 解析失败回退模板，防止格式幻觉

三句话概括：**规则找位置，模型判可控性，程序验事实。**

现在这句话有双向实测支撑：模型把 11 个误报全判 DROP、3 个真漏洞全判 KEEP（区分能力成立）；模型自己生成的错误 payload 全被真实 HTTP 判 miss（兜底机制成立）。面经第 8、9 两题不再是纸上谈兵。

## 八、运行方式

完整打点流程（自带靶子，跑完自动关闭）：

```
/Users/liyuhang/.local/bin/python3.12 \
/Users/liyuhang/代码库/靶场/ai-audit-agents/audit_agents.py
```

扫任意项目（只跑 Agent A）：

```
/Users/liyuhang/.local/bin/python3.12 \
/Users/liyuhang/代码库/靶场/ai-audit-agents/audit_agents.py \
--scan /Users/liyuhang/代码库/waf-lab
```

接真模型做语义增强（任何 OpenAI 兼容接口）：

```
LLM_ENDPOINT=https://api.deepseek.com/v1/chat/completions \
LLM_API_KEY=你自己的key \
LLM_MODEL=deepseek-chat \
/Users/liyuhang/.local/bin/python3.12 \
/Users/liyuhang/代码库/靶场/ai-audit-agents/audit_agents.py \
--scan /Users/liyuhang/代码库/waf-lab
```

续跑上一次状态：`--resume`。中间产物统一在 `pipeline/` 目录。

## 九、下一步

原计划的"接真 LLM 验证误报筛选"已经完成，见 5.3 / 5.4 两组实测。

可以继续的方向：

- 把 `target_app.py` 换成别的靶场或真实授权项目，看模型在更复杂的污点链上是否仍然稳定
- 给 Agent A 补上真正的污点传播分析（CodeQL 或简易数据流图），和 LLM 方案做误报率对比
- 把多轮 loop 跑起来（当前都是第一轮提前终止），验证失败回退生成的变异 payload 是否有实际收益

安全提醒：API key 只通过环境变量传入，没有写入项目文件。如果 key 曾在公开渠道粘贴过，建议在服务商后台轮换。
