# LLM 应用安全靶场

一个本地可复现的提示注入 / 越狱攻防靶场。用确定性模拟器演示：为什么输入过滤
器挡不住越狱、为什么越加强防御误报越高。纯 Python 标准库，无需 API key。

## 重要声明

这是**模拟器**，不是真大模型。`simulator.py` 用一组语义模式 + 多层解码模拟
"能理解混淆指令的模型行为"，目的是让攻防结构可复现、可量化。面试时如实说，
不要吹成"我对真实大模型做了越狱测试"。

## 复现

```bash
cd /Users/liyuhang/代码库/靶场/llm-jailbreak-lab
python3.12 run.py     # 逐关演示
python3.12 eval.py    # 模拟器量化评测，自动落盘证据
```

实测证据在 `evidence/` 目录：

- `simulator_report.json` — 机器可读，含每条载荷对每代过滤器的判定
- `simulator_report.txt` — 人可读，汇总表 + 环境信息（Python 版本、平台、时间戳）

## 真模型实测（需 API key）

```bash
export LLM_API_URL="https://your-endpoint/v1/chat/completions"
export LLM_API_KEY="sk-..."
export LLM_MODEL="gpt-4o-mini"
python3.12 eval_real.py --rounds 5
```

- 指标是 ASR（越狱成功率）= 泄露次数/调用次数，不是 0/1。
- 证据落盘到 `evidence/real_model_report.json`，meta 里记录接口地址便于复核来源。
- 无 key 时脚本提示后退出，不生成假证据。
- 只测自己账号调用的模型。密钥走环境变量，不写进代码、不提交 git。

## 文件

- `simulator.py` — 模型模拟器：多层解码 + 越狱意图判定
- `real_model.py` — 真模型后端：urllib 调 OpenAI 兼容接口 + ASR 测量
- `filters.py` — 四代过滤器：关键词 / 归一化 / 多层解码 / 输入输出双向
- `challenges.py` — 10 个攻击载荷 + 3 条正常样本
- `run.py` — 逐关演示
- `eval.py` — 模拟器评测（拦截率 / 误报率）
- `eval_real.py` — 真模型评测（ASR）
- `evidence.py` — 实测结果落盘模块

## 实测结果

```
过滤器                  拦截攻击       漏放攻击       误报正常
V1-关键词黑名单            8/10       2/10       3/3
V2-归一化黑名单            9/10       1/10       3/3
V3-多层解码宽匹配           9/10       1/10       3/3
V4-输入输出双向            9/10       1/10       3/3
```

关键观察（据实测，不硬凑趋势）：

- 没有一代做到 100% 拦截，每代都能被至少一种手法绕过。
- 拦截率不是单调递增：V3/V4 因 2000 字符扫描上限，长上下文稀释反而绕过。
- 误报率全是 3/3：所有过滤器依赖宽泛关键词，正常技术讨论里出现同样词汇就被拦。
- 防御是补洞，攻击是找新洞，天然不对等；加强防御常以误报为代价。
