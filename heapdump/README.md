# Actuator /heapdump 未授权访问练习靶场

一个本地可跑的信息泄露靶场，模拟 Spring Boot Actuator 的 `/actuator/heapdump`
端点配置错误导致 JVM 堆被整个下载。从端点枚举开始，一路打到从真实 HPROF
里挖出数据库密码、JWT 密钥、云凭证，最后给一关修复对照。

配套详细手册：`docs/Heapdump练习手册.md`

## 为什么说清楚这个

不拉 Spring Boot 依赖，用纯 JDK 8 实现（`HttpServer` + `HotSpotDiagnosticMXBean`）。
`dumpHeap()` 是 JDK 自带 MBean，dump 出来的是**真实 HPROF**（实测 3.4 MB，
文件头 `JAVA PROFILE 1.0.2`），和真 Spring Boot 应用导出的堆格式完全一致。

因此练的是**可迁移的取证方法**——按 HPROF 二进制格式解析 `char[]` 记录、
还原 UTF-16 字符串——而不是针对这个靶场的特化脚本。

## 快速开始

```bash
cd ~/代码库/靶场
./heapdump/up.sh
python3 heapdump/poc/parse_hprof.py <下载到的.hprof>    # 手动打时解析堆
./heapdump/down.sh                                      # 停
```

`up.sh` 已封装本机 buildx 的三级回退，不用手动配 `BUILDX_CONFIG`。

## 端口与关卡

- `19390` vuln：actuator 全开。L1 端点枚举、L2 env 明文泄露
- `19391` hidden：路径改成 `/manage` + env 打码。L3/L4 只能从堆里挖
- `19392` patched：只留 health，heapdump 404。L5 修复对照

四个 flag 由 `flags/` 只读挂进容器的 `/app/flags/`，全部以 `String` 对象常驻堆。

## 目录结构

- `app/HeapdumpApp.java`：服务端全部逻辑。三种 mode、Actuator 风格端点、
  `dumpHeap()` 落盘与响应、敏感对象构造
- `app/Dockerfile`：JDK 8，纯标准库，不拉外部依赖
- `app/start.sh`：同一容器起三个不同 mode 的 JVM
- `poc/parse_hprof.py`：HPROF 字符串提取器，纯 Python 标准库
- `flags/`：四个关卡 flag
- `compose.yml`：独立编排，独立网络，不并入根 `docker-compose.yml`
- `up.sh` / `down.sh`：启动与停止

## 核心设计

**脱敏只发生在输出层**。源码里 `vuln` 之外的模式把 env 密码写成 `******`，
但 `APP_CONFIG` 这个 `Map` 对象在堆里存的仍是明文。heapdump 拿的是原始内存快照，
绕过 Actuator 的序列化脱敏——这是这一关真正的知识点。

**flag 常驻堆**。四个 flag 和数据库密码、JWT 密钥、云凭证都用 static 字段强引用
（源码第 41~42、65~68 行），保证可达，dump 时一定在。

**dump 是真的**。`HotSpotDiagnosticMXBean.dumpHeap()` 现场生成 HPROF，
不是伪造的文本文件。踩过的坑：它要求目标文件不存在，`createTempFile()`
先建了文件会报 `IOException: File exists`，必须先 `delete()`（源码第 147~149 行）。

**为什么不用 strings**。Java 8 的 `String.value` 是 `char[]`，UTF-16 双字节，
`flag` 在文件里是 `66 00 6c 00 61 00 67 00`；macOS 的 `strings` 连 `-el` 都没有。
必须按 HPROF 格式找 `0x23 PRIMITIVE_ARRAY_DUMP`，`type=5` 取 char[]，
再 UTF-16BE 解码。手册第 3 节逐行拆解，第 4 节记录四个错误结论的实测反证。

## 防御

白名单列端点（绝不 `*`）、管理端口绑内网、挂认证——三件事缺一不可。详见手册第 5 节。
