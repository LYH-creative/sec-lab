# RASP 绕过靶场

一个可本地跑通的 RASP（Runtime Application Self-Protection，运行时应用自我保护）攻防练习场。
用**真的 Java Agent + ASM 字节码插桩**实现检测，8 个关卡层层加码覆盖实战中主流的绕过手法。

```
一句话目标：每关先用「直连路径」确认 RASP 拦下来了，再换一条 RASP 看不见的路径读到 flag。
```

## 启停与端口

```bash
./setup.sh                        # 构建并启动（独立使用本靶场）
docker compose down               # 停止
python3 poc/rasp_exp.py           # 一键验证 8 关（纯标准库）
python3 poc/rasp_exp.py 1 3 5     # 只打指定关卡
```

也可从仓库根目录用 `./lab.sh up` 一起启动，此时由根编排接管。

| 关卡 | 地址 | 一句话弱点 |
|---|---|---|
| L1 | <http://127.0.0.1:18901/> | 只 hook `Runtime.exec`，换等价 API |
| L2 | <http://127.0.0.1:18902/> | 高层 API 都 hook 了，底层构造器没 hook |
| L3 | <http://127.0.0.1:18903/> | 构造器也 hook 了，但 native 方法插不进探针 |
| L4 | <http://127.0.0.1:18904/> | 只查请求线程，子线程没有上下文 |
| L5 | <http://127.0.0.1:18905/> | 只信业务包调用者，脚本引擎的栈来自 jdk.nashorn |
| L6 | <http://127.0.0.1:18906/> | 只 hook `FileInputStream`，换 NIO/RandomAccessFile |
| L7 | <http://127.0.0.1:18907/> | Java 层全 hook，但 JNI 在 C 层执行 |
| L8 | <http://127.0.0.1:18908/> | RASP 自己的管理端口 9998 无鉴权，配合 SSRF 直接关掉 |

L8 的 9998 只在容器内监听，不映射到宿主机，攻击必须走应用的 SSRF 入口。

## 整体架构

一个容器里跑 8 个独立 JVM 进程，每个进程加载同一个 agent jar，但带不同的 `-Drasp.*` 参数：

```
                          ┌────────────────────────────────────┐
   浏览器 / exp  ──HTTP──▶ │  LabServer（com.sun.net.httpserver） │
                          │  l1~l8 各自一个 JVM：8081~8088      │
                          └───────────────┬────────────────────┘
                                          │ 危险调用
                          ┌───────────────▼────────────────────┐
                          │  JVM 核心类（已被 ASM 插桩）         │
                          │  Runtime.exec / ProcessBuilder /   │
                          │  UNIXProcess.<init> / FileInputStream│
                          │      ↓ check(sinkId)                │
                          │  RaspGuard（bootstrap classpath）   │
                          │  看 hooks + mode + 调用栈 → 拦/放    │
                          └────────────────────────────────────┘
```

三个 Java 类的分工：

- **RaspAgent**：`premain` 入口。把 agent jar 追加到 bootstrap classpath，
  注册 transformer，并主动 `retransformClasses` 已加载的核心类。
- **RaspTransformer**：ASM 插桩器。在危险方法入口插入
  `RaspGuard.check("SINK_ID")`。**只给本关启用的 hook 点插桩**——理由见下面的踩坑记录。
- **RaspGuard**：检测引擎，跑在 bootstrap 层，只能用 JDK 自带的类。
  按 `rasp.hooks`（黑名单）+ `rasp.mode`（上下文策略）决定拦还是放，并写日志到
  `/tmp/rasp_lN.log`（每关页面上 `/log` 可看）。

`lab.port` / `lab.level` 决定应用监听端口和读哪个 flag；`rasp.hooks` / `rasp.mode` 决定防护强度。
`start.sh` 里能看到每关的完整参数，改动防护配置只需改那一个文件。

## RASP 绕过的本质

RASP 不像 WAF 那样匹配流量特征，它在**应用运行时**给危险函数装探针，
结合上下文（调用栈、当前线程、参数）判断是否拦截。听起来很强，但它有一个结构性的软肋：

> 探针只能装在「被 hook 的那个具体方法」上。
> 只要存在另一条等价路径——换 API、换调用层级、换线程、换语言层——能到达同样的效果，
> 而那条路径上没装探针，检测就失效了。

8 个关卡就是把这个软肋从浅到深拆开：

```
L1  换一个同层 API              ProcessBuilder 代替 Runtime.exec
L2  往下挖一层                  反射构造 UNIXProcess（绕过高层 API 探针）
L3  再往下挖 + native 盲区      Unsafe 跳过构造器，直接反射 native forkAndExec
L4  打断上下文                  把命令丢进子线程，request 标记不会继承
L5  混淆调用栈来源              Nashorn 脚本发起，栈里是 jdk.nashorn.*
L6  换一类 sink                 NIO / RandomAccessFile 代替 FileInputStream
L7  换一个语言层                JNI 的 C 层 popen，Java 探针完全看不见
L8  不打漏洞打防御本身           SSRF 关掉 RASP 的无鉴权管理接口
```

前 7 关是「找没装探针的路径」，第 8 关是「让探针整体下线」。
这也是实战里打 RASP 的两个大方向。

## 每关细节

**L1 · 等价 API**：`Runtime.exec()` 和 `new ProcessBuilder().start()` 最终都走同一套底层 fork，
但 RASP 只 hook 了前者。换一个写法就过。

**L2 · 反射底层类**：`java.lang.UNIXProcess` 是命令执行的真正实现类，但它是包私有的，
编译期拿不到，要用反射：`Class.forName` → `getDeclaredConstructors()[0]` → `setAccessible(true)`。
RASP 的探针在高层 API 上，这条路径一个都碰不到。

**L3 · Unsafe + native**：把 L2 的构造器也 hook 之后，反射构造会被拦。但有两个盲区叠加：
`sun.misc.Unsafe.allocateInstance()` 可以在**不调用构造器**的前提下创建对象；
`forkAndExec` 是 `native` 方法，根本没有 Java 字节码，ASM 无从插桩。
两者结合，整条链路在 RASP 眼里「什么都没发生」。

**L4 · 线程上下文**：很多 RASP 为了性能只检查「HTTP 请求线程」（OpenRASP 的 `doCheck`
就是类似设计）。应用在入口调 `RaspGuard.markRequest()` 打标记，标记存在 `ThreadLocal` 里，
**不会继承到子线程**。把命令丢进 `new Thread(...)`，那个线程的上下文是空的，判定直接放行。

**L5 · 调用栈来源**：RASP 升级为「全线程检查 + 调用者必须是 `lab.app.*` 业务包」。
直接 `Runtime.exec` 会被拦。但用 JDK8 内置的 Nashorn 脚本引擎，
让 JS 去 `Java.type('java.lang.Runtime')` 再 `exec`，栈顶的真实调用者变成
`jdk.nashorn.internal.scripts.*`，不在受保护包里，于是被当成「框架自己的调用」放行。

**L6 · sink 差异**：文件读取的等价 API 很多：`FileInputStream`、`Files.readAllBytes`、
`RandomAccessFile`……只 hook 第一种，换另外任意一种都能读走文件。

**L7 · native 层**：命令执行的所有 Java 层 API 全 hook、调用栈也查。但 JNI 的
`nativePopen()` 是 C 代码，直接调 glibc 的 `popen()`。RASP hook 的是 JVM 里的方法，
native 代码跟操作系统打交道，探针一个都碰不到。这是**Java 层 RASP 的理论天花板**。

**L8 · 打防御本身**：RASP Agent 自己开了一个本地管理端口 `127.0.0.1:9998`，
提供 `/disable`、`/status`，**没有鉴权**。应用恰好有一个 SSRF 入口
`GET /fetch?url=...`。先从 SSRF 请求 `http://127.0.0.1:9998/disable` 把 RASP 关掉，
再随便执行。这是真实攻防里相当致命的一类组合：防御组件自身成了攻击面。

## 认知纠错（调试过程中的几次误判）

这一节记录从零搭到跑通 8/8 的过程中，几个"想当然但错了"的判断。留着是因为它们比结论本身更有价值。

**误判一：以为注册 transformer 就万事大吉。**
第一版只在 `premain` 里 `addTransformer`，结果 L1 的 `Runtime.exec` 根本没被拦。
原因：`java.lang.Runtime` 在 JVM 启动早期就加载完了，**根本不会走 transformer**。
必须显式 `instrumentation.retransformClasses(Runtime.class)` 补装探针。
真实 RASP 的工程复杂度很大一部分就在这里。

**误判二：以为"不插桩就没影响"，于是在所有核心类上都跑一遍 retransform。**
L2 的反射构造器一直报 `IllegalAccessException: can not access a member ... with modifiers "public"`，
但我单独写测试类验证，`setAccessible` 明明成功了。查到最后发现：
**`retransformClasses(UNIXProcess.class)` 这个动作本身**就会改变 JVM 内部类的反射元数据，
哪怕 transform 返回 `null` 不修改字节码。L2 本来就不 hook UNIXProcess，
却因为 `premain` 无差别 retransform 了所有目标类而把它"碰坏"了。
修法：只 retransform 本关启用了 hook 的类。

**误判三：ASM 报错 `LocalVariablesSorter only accepts expanded frames` 时，以为要给构造函数传 flag。**
第一反应是把 `EXPAND_FRAMES` 传给 `new ClassReader(bytes, flag)`——编译直接失败，
ASM 9.6 根本没有这个构造函数签名。正确的是把它传给 `cr.accept(cv, EXPAND_FRAMES)`。
`ProcessBuilder`、`UNIXProcess` 这类带 try/catch 的类不走这一步，插桩就会失败。

**误判四：L6 进程一启动就崩，以为是 flag 读取路径写错。**
实际是 RASP 自己把自己拦死了：JVM 启动和 HTTP 初始化（`java.util.Currency`
读 locale 资源）都会用 `FileInputStream`，全局 hook 会把这些**框架内部读取**也拦下来。
第一版用"栈里有没有 `lab.app.*`"来区分，结果又误伤——因为 HTTP 请求线程深层栈里
一定有 `lab.app.LabServer$Router.handle`。最终改成只看**紧挨着 FileInputStream 的第一帧**：
业务读是 `lab.app.LabServer.readByFis`（拦），框架读是 `java.util.Currency$1.run`（放）。
真实 RASP 的误报治理，本质上就是这类上下文判定的精细度问题。

**误判五：报错说 `modifiers "public"` 就一定是构造器的问题。**
L2 的 `getInputStream()` 调用一直失败，报错写着 "member ... with modifiers public"，
我盯着构造器查了半天。其实那个 `public` 说的是**方法**的修饰符——
`UNIXProcess.getInputStream()` 是 public 方法，但所属类是 package-private，
从 `lab.app` 包访问必须 `method.setAccessible(true)`。报错文本极具误导性。

## 验证结果

容器起来后跑 `python3 poc/rasp_exp.py`，输出形如（每关两步，直连_BLOCK / 绕过_FLAG）：

```
L7  native 层：JNI popen 在 C 层执行，Java 探针失明
----------------------------
  [1] 直连 api=runtime         → 被 RASP 拦截 ✓
  [2] 绕过 api=jni             → FLAG{rasp_l7_hook_bypassed} ✓
...
通过 8/8 关
```

完整实测记录见 `evidence/run.txt`。也可在每关页面点"查看 RASP 日志"，
对照 `BLOCK` / `ALLOW ... reason=...` 看清楚每一条判定。

## 目录

```
rasp-bypass/
├── Dockerfile              # 多阶段构建：拉 ASM → 编译 agent/app → gcc 编 JNI so
├── compose.yml             # 独立启动用；8 关端口 + 9 个只读 flag 挂载
├── start.sh                # 起 8 个 JVM，每关不同的 -Drasp.hooks/mode
├── setup.sh                # 一键构建启动
├── agent/src/lab/rasp/
│   ├── RaspAgent.java      # premain：bootstrap 注入 + retransform
│   ├── RaspTransformer.java# ASM 插桩：只给本关启用的 sink 插探针
│   └── RaspGuard.java      # 检测引擎：黑名单 + 上下文 + 调用栈判定 + 日志
├── app/src/lab/app/
│   └── LabServer.java      # 零依赖 Web 服务 + 8 关的所有执行/读取路径
├── native/NativeExec.c     # L7 的 JNI popen
├── flags/l1.flag~l8.flag
├── poc/rasp_exp.py         # 一键验证（纯标准库）
└── evidence/run.txt        # 实测输出
```

## 边界

本靶场只在本地 Docker 环境使用，所有"攻击"针对自己起的容器。
RASP 的攻防是防御研究的一部分：理解绕过手法是为了设计更完整的 hook 覆盖和上下文校验，
不是拿去打未授权系统。

---

## 逐关解法与原理

下面每一关都给出可以直接复制执行的解法，以及「为什么拦、为什么绕过去」的原理。
所有命令假设靶场已启动（`./setup.sh`），bash 环境。

统一的观测方法——每关都能看 RASP 的判定日志：

```bash
# 页面版：打开 http://127.0.0.1:1890N/log
# 命令行版（N 换成关卡号）：
curl -s 'http://127.0.0.1:1890N/log' | grep -oE '(BLOCK|ALLOW)[^<]*'
```

日志里的 `reason` 是关键：`SINK_NOT_HOOKED` 表示根本没装探针，
`NO_REQUEST_CONTEXT` / `UNTRUSTED_CALLER` 表示装了但上下文判定放行了，
`RASP_DISABLED` 表示防护被整个关掉了。对照它就能看懂每关绕在哪一层。

### L1 · 等价 API 替换

先看直连会被拦：

```bash
curl -s -X POST 'http://127.0.0.1:18901/exec' \
  --data-urlencode 'api=runtime' \
  --data-urlencode 'cmd=cat /flag_l1'
```

输出：`被 RASP 拦截 / RASP blocked: RUNTIME_EXEC`

绕过解法：

```bash
curl -s -X POST 'http://127.0.0.1:18901/exec' \
  --data-urlencode 'api=processbuilder' \
  --data-urlencode 'cmd=cat /flag_l1'
```

输出：`FLAG{rasp_l1_hook_bypassed}`

原理：
- 这一关的 JVM 参数是 `-Drasp.hooks=RUNTIME_EXEC -Drasp.mode=blacklist`，
  ASM 只给 `java.lang.Runtime.exec` 装了探针——方法入口被插入了 `check("RUNTIME_EXEC")`。
- `Runtime.exec()` 和 `new ProcessBuilder().start()` 是两条并列的命令入口，
  最终都汇入 `UNIXProcess` 去 fork 进程。但 RASP 只在前者装了摄像头。
- 改用 `ProcessBuilder.start` 后，`check()` 根本不会被调用，
  日志里连这条执行的 `ALLOW` 都不会出现——RASP 对这次执行完全无感。
- 这是最浅的一层绕过：黑名单没覆盖等价 API。

### L2 · 反射底层类

直连被拦（同上，`api=runtime`），绕过解法：

```bash
curl -s -X POST 'http://127.0.0.1:18902/exec' \
  --data-urlencode 'api=reflect' \
  --data-urlencode 'cmd=cat /flag_l2'
```

输出：`FLAG{rasp_l2_hook_bypassed}`

原理：
- 这一关 hook 了 `RUNTIME_EXEC` 和 `PROCESSBUILDER_START` 两个高层 API，
  但底层的 `java.lang.UNIXProcess` 构造器没装探针。
- `UNIXProcess` 才是真正调用 `forkAndExec` 执行命令的类，而且它是包私有的，
  编译期 `lab.app` 包拿不到它。解法用反射在运行期突破：
  `Class.forName("java.lang.UNIXProcess")` → `getDeclaredConstructors()[0]` →
  `setAccessible(true)` → `newInstance(...)` 传入 prog/argBlock 等参数。
- 整条路径不经过 `Runtime.exec` 也不经过 `ProcessBuilder.start`，
  两个探针都没被触发。日志显示 `reason=SINK_NOT_HOOKED`（如果有记录的话）——
  本质上就是「往下挖一层，找到了没装摄像头的实现」。

### L3 · Unsafe + native 盲区

直连被拦，绕过解法：

```bash
curl -s -X POST 'http://127.0.0.1:18903/exec' \
  --data-urlencode 'api=unsafe' \
  --data-urlencode 'cmd=cat /flag_l3'
```

输出：`FLAG{rasp_l3_hook_bypassed}`

原理：
- 这一关把 `UNIXPROCESS_INIT` / `PROCESSIMPL_INIT` 构造器也 hook 了，
  所以 L2 的反射构造路径会在构造器入口被 `check("UNIXPROCESS_INIT")` 拦下。
- 两个盲区叠加实现绕过：
  - `sun.misc.Unsafe.allocateInstance(Class)` 可以在**完全不调用构造器**的情况下创建对象，
    于是 `<init>` 上的探针被跳过；
  - `UNIXProcess.forkAndExec` 是 `native` 方法，只有方法声明没有 Java 字节码，
    ASM 根本没有地方可以插 `check()`——这是 Java 层 RASP 的理论盲区。
- 解法：用 Unsafe 分配出 UNIXProcess 对象，反射调用 `forkAndExec` 执行命令，
  再反射 `initStreams` + `getInputStream` 拿到回显。全程没有任何被插桩的方法被调用，
  RASP 眼里「什么都没发生」。

### L4 · 线程上下文切换

直连被拦，绕过解法：

```bash
curl -s -X POST 'http://127.0.0.1:18904/exec' \
  --data-urlencode 'api=thread' \
  --data-urlencode 'cmd=cat /flag_l4'
```

输出：`FLAG{rasp_l4_hook_bypassed}`

原理：
- 这一关所有 exec hook 都开了，但 `rasp.mode=request-thread`——
  这是很多 RASP 为了性能做的取舍：只检查「HTTP 请求线程」里的危险调用。
- 应用在 router 入口调 `RaspGuard.markRequest()`，把当前线程标记成请求线程，
  标记存在 `ThreadLocal` 里。**`ThreadLocal` 不会继承到子线程**。
- 解法把 `Runtime.exec` 丢进 `new Thread(...)` 里执行。子线程的
  `REQUEST.get()` 返回 false，`check()` 里这一句直接放行：

  ```java
  if ("request-thread".equals(MODE) && !Boolean.TRUE.equals(REQUEST.get())) {
      log("ALLOW", sink + " | reason=NO_REQUEST_CONTEXT ...");
      return;
  }
  ```

- 日志能看到 `reason=NO_REQUEST_CONTEXT thread=attacker-worker`，
  说明探针触发了，但因为线程没有上下文标记而放行。

### L5 · 脚本引擎混淆调用栈

直连被拦，绕过解法：

```bash
curl -s -X POST 'http://127.0.0.1:18905/exec' \
  --data-urlencode 'api=script' \
  --data-urlencode 'cmd=cat /flag_l5'
```

输出：`FLAG{rasp_l5_hook_bypassed}`

原理：
- 这一关升级成 `rasp.mode=caller-check`：全线程检查，而且要求「直接调用者」必须来自
  `lab.app.*` 业务包。`isProtectedCaller()` 会从调用栈里找第一个真实调用帧来判断。
- 直接 `Runtime.exec` 的调用者是 `lab.app.LabServer.execRuntime`，在受保护包里，被拦。
- 解法用 JDK8 内置的 Nashorn 脚本引擎，让 JS 去执行命令：

  ```javascript
  var Runtime = Java.type('java.lang.Runtime');
  var p = Runtime.getRuntime().exec(cmd);
  ```

  此时 `exec` 的直接调用者变成 `jdk.nashorn.internal.scripts.*`，
  不在 `lab.app.*` 里，被判定成「框架自己的合法调用」而放行。
- 日志里 `reason=UNTRUSTED_CALLER top=jdk.nashorn...` 印证了这一点。
  本质是 RASP 用「调用者身份」做信任判断，而脚本引擎动态生成的调用者不在信任名单里。

### L6 · 换一类 sink（文件读取）

这一关端点是 `/read`，参数是 `file`。先看直连被拦：

```bash
curl -s -X POST 'http://127.0.0.1:18906/read' \
  --data-urlencode 'api=fileinputstream' \
  --data-urlencode 'file=/flag_l6'
```

输出：`被 RASP 拦截 / RASP blocked: FILEINPUTSTREAM_INIT`

绕过解法（两种都可以）：

```bash
# 用 NIO
curl -s -X POST 'http://127.0.0.1:18906/read' \
  --data-urlencode 'api=nio' \
  --data-urlencode 'file=/flag_l6'

# 用 RandomAccessFile
curl -s -X POST 'http://127.0.0.1:18906/read' \
  --data-urlencode 'api=randomaccess' \
  --data-urlencode 'file=/flag_l6'
```

输出：`FLAG{rasp_l6_hook_bypassed}`

原理：
- 这一关只 hook 了 `java.io.FileInputStream.<init>`。
  `Files.readAllBytes()` 和 `RandomAccessFile` 是另外两套读取实现，都没装探针，直接放行。
- 这一关还有个容易踩的坑，能帮你理解 RASP 的工程难点：
  JVM 自己大量使用 `FileInputStream`——启动时读 jar/class，
  甚至在 HTTP 线程里初始化 `java.util.Currency` 都会读 locale 资源文件。
  如果全局拦截，L6 进程一启动就会被自己的 RASP 拦死。
- 所以 RaspGuard 对文件 sink 加了上下文判定：只看**紧挨着 FileInputStream 的第一帧**。
  业务读的第一帧是 `lab.app.LabServer.readByFis`（拦），
  JDK 内部读是 `java.util.Currency$1.run`（放）。
  换成 NIO / RandomAccessFile 后，探针压根没被触发，连判定都不用做。
- 日志里能看到 `reason=JDK_INTERNAL_FILE_READ`（框架读被放行）和
  `BLOCK FILEINPUTSTREAM_INIT`（业务读被拦）的对照。

### L7 · native 层绕过

直连被拦，绕过解法：

```bash
curl -s -X POST 'http://127.0.0.1:18907/exec' \
  --data-urlencode 'api=jni' \
  --data-urlencode 'cmd=cat /flag_l7'
```

输出：`FLAG{rasp_l7_hook_bypassed}`

原理：
- 这一关把所有 Java 层命令 API 全 hook 了，还开了 `caller-check` 调用栈检查。
  前六关的各种 Java 层手法在这里全都会被抓住。
- 但 `api=jni` 走的是 `nativePopen()`——一个 JNI native 方法，
  实现在构建阶段用 gcc 编译的 `libnativeexec.so` 里，直接调用 C 标准库的 `popen()`：

  ```c
  FILE *pipe = popen(cmd, "r");
  ```

- 命令在操作系统层面执行，完全不经过 `java.lang.Runtime` / `ProcessBuilder` /
  `forkAndExec` 这些被插桩的 Java 方法，调用栈里也没有它们。
  RASP hook 的是 JVM 内部的方法，native 代码直接跟 glibc 打交道，探针一个都碰不到。
- 这是 Java 层 RASP 的理论天花板：想防这一类，必须上 JVMTI / JNI 层甚至内核层的检测，
  纯 Java Agent 无能为力。这也是真实攻防里 JNI/JNA 一直是 RASP 绕过重灾区的原因。

### L8 · 打 RASP 自身（SSRF 关防护）

先看直连被拦：

```bash
curl -s -X POST 'http://127.0.0.1:18908/exec' \
  --data-urlencode 'api=runtime' \
  --data-urlencode 'cmd=cat /flag_l8'
```

输出：`被 RASP 拦截 / RASP blocked: RUNTIME_EXEC`

绕过分两步。第一步，用应用的 SSRF 入口请求 RASP 的本地管理端口，把防护关掉：

```bash
curl -s 'http://127.0.0.1:18908/fetch?url=http%3A%2F%2F127.0.0.1%3A9998%2Fdisable'
```

（URL 里的 `:` 和 `/` 必须编码成 `%3A` `%2F`，否则会被当成查询串分隔符。）

第二步，再执行原本会被拦的命令：

```bash
curl -s -X POST 'http://127.0.0.1:18908/exec' \
  --data-urlencode 'api=runtime' \
  --data-urlencode 'cmd=cat /flag_l8'
```

输出：`FLAG{rasp_l8_hook_bypassed}`

原理：
- 这一关 Java 层 hook 全开、调用栈也查，正面硬刚没有 Java 层路径可走。
- 突破口不在漏洞，而在**防御组件自身**：RASP Agent 在 premain 里起了个本地 HTTP 服务，
  监听 `127.0.0.1:9998`，提供 `/status`、`/disable`、`/enable`，**没有任何鉴权**。
  任何能访问这个端口的人都能把防护关掉。
- 应用恰好有个 SSRF 入口 `GET /fetch?url=...`，服务端会用 `new URL(url).openStream()` 发起请求。
  让它去请求 `http://127.0.0.1:9998/disable`，管理接口把 `RaspGuard.enabled` 设为 false，
  并记下日志 `RASP DISABLED via admin port 9998`。
- 之后每次 `check()` 一进来就命中：

  ```java
  if (!enabled) {
      log("ALLOW", sink + " | reason=RASP_DISABLED");
      return;
  }
  ```

  所有探针形同虚设，随便执行。
- 这是真实攻防里非常致命的一类组合：**防御组件自身成了攻击面**。
  管理接口的鉴权、网络隔离，和它的检测规则同等重要。

### 一条命令复现全部

```bash
cd /Users/liyuhang/代码库/靶场/rasp-bypass
python3 poc/rasp_exp.py
```

脚本对每关都先打一次直连确认「被拦截 ✓」，再打绕过路径拿 flag，最后汇总通过数。
实测输出保存在 `evidence/run.txt`。
