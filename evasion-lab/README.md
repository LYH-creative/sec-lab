# 静态混淆最小实验台 · evasion-lab

纯本地、纯静态的"编译选项 / 字符串异或 / 加壳"对比实验。回答绿盟面经第 41~43 题：
C2 免杀你怎么做、用了哪些工具如何编译、静态混淆怎么做。

> 边界先说死：**本实验不是免杀，不碰任何真实杀软**。所有变体都是只打印的良性 Go 程序，
> 实验只测「二进制静态特征」这一层（strings / 符号 / 熵 / Mach-O 格式）。
> 没做过真实免杀对抗——面试照这个边界说。

## 一、目录

- `src/beacon.go`：明文基线（5 个特征串，纯打印，不联网）
- `src/beacon_xor.go`：字符串异或版（key `0x5A`，运行时 decode 成明文再打印）
- `loader/loader.go`：压缩壳 loader（`go:embed` gzip payload，运行时解压到临时文件再 exec）
- `build.py`：编译 7 个变体 + 量指标 + 简化静态打分 + 落盘 `evidence/`
- `detector.py`：简化静态检测器（strings 特征 / nm 符号 / 熵 / Mach-O）
- `verify.py`：18 项断言，`--rerun` 可重建再校验
- `练习手册.md`：分关实操、命令、实测输出、报错判读、认知纠错
- `evidence/evasion_report.json` / `.txt`：实测结果

## 二、复现

```bash
cd /Users/liyuhang/代码库/靶场/evasion-lab
/Users/liyuhang/.local/bin/python3.12 build.py
/Users/liyuhang/.local/bin/python3.12 verify.py
/Users/liyuhang/.local/bin/python3.12 verify.py --rerun
```

工具链：Go 1.27.3 darwin/arm64（`/Users/liyuhang/sdk/go/bin/go`），`CGO_ENABLED=0`；
只用 Go 标准库 + Python 标准库。**UPX 未安装**，加壳层用「整文件 XOR」与「gzip 压缩」自演示，不是真实加壳器。

## 三、实测结果（2026-12-24，18/18 通过）

```
变体              大小(字节)    熵   特征   符号(定/U)  Mach-O  路径泄露  分数        运行
baseline           2413346  6.91  5/5  2365/58    yes     leak     125(ALERT)  ok
stripped           1571250  6.07  5/5     0/58    yes     -        100(ALERT)  ok
xorstr             2413506  6.91  0/5  2370/58    yes     leak      25         ok
xorstr_stripped    1571250  6.07  0/5     0/58    yes     -          0         ok
packed_xor         1571250  6.07  0/5     0/0     no      -         25         n/a
packed_gzip         678265  7.98  0/5     0/0     no      -         55(ALERT)  n/a
loader             2556034  6.82  0/5     0/74    yes     -          0         ok
```

- baseline：5 个特征串全明文；符号 2365 个；构建路径泄露；静态分 125 告警
- stripped（`-trimpath -ldflags "-s -w"`）：定义符号归零、路径消失、体积降 35%，但**特征串 5/5 还在**，仍然告警
- xorstr：字符串异或后特征 0/5，但符号和构建路径还在（25 分）
- xorstr_stripped：特征 0、定义符号 0 → 简化检测器 0 分
- packed_xor：全文件 XOR 0x3C 后不再像 Mach-O（不能执行）、特征 0，**熵不变（6.07）**
- packed_gzip：gzip -9 后体积 678KB、熵升到 7.98、非 Mach-O → 触发告警（高熵 30 + 非标准格式 25）
- loader：嵌入 gzip payload，运行期解压写临时文件再执行；运行输出与 baseline 完全一致；静态分 0

## 四、两个被数据打脸的点（面试可讲）

1. **打包 key 不能和源码异或 key 相同**：最初源码字符串用 `0x5A` 异或、整文件也 XOR `0x5A`，
   两次抵消，打包文件里反而**还原出明文特征**（`EvasionLabBeacon/0.1c2.evasion-lab.example...`）。
   修法：整包用不同 key（`0x3C`）。
2. **单字节 XOR 不改熵**：对每个字节做常量 XOR 是字节值集合上的置换，只重排直方图，
   香农熵不变（6.07 → 6.07），也不是合法 Mach-O；真正把熵拉上去的是 **gzip 压缩**（7.98）。

## 五、面试口径（绿盟第 41~43 题）

- **免杀 / 静态混淆怎么做**：本地做过最小静态对比——编译层用 `-trimpath -ldflags "-s -w"` 去符号和构建路径；
  字符串层把特征串异或后运行时解码；打包层做整文件 XOR 与 gzip 压缩壳、再写 loader 在运行期解包执行。
  但我没做过真实杀软对抗。
- **具体用了哪些工具、如何编译**：Go 1.27（`go build`）+ Python 标准库（构建/度量）；命令就是
  `go build -trimpath -ldflags "-s -w"`；`go:embed` + `compress/gzip` 做 loader。
- **静态混淆的局限**：`-s -w` 只去符号不去字符串；XOR 可逆（单字节 XOR 连熵都不升）；
  压缩壳会把熵和「非标准 Mach-O」变成新特征；loader 静态分 0，但运行时写临时文件 + exec 可被行为/内存检测看到。
- **证据**：`evidence/evasion_report.json`；`verify.py` 18/18；每条都带数字。

## 六、不是免杀（说清楚）

- 没有对任何杀软/EDR 做实测；简化检测器是教学模型（阈值 50），不等于真实检出率
- 没有做 Windows PE、没有 API 动态调用、没有进程注入/内存加载/反调试
- **没做过真实免杀**，被问到如实说：这是静态特征层的原理验证
