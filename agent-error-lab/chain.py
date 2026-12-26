"""
chain.py —— 多步 Agent 链 + 误差传播模型 + 三种缓解策略。

=============================================================================
误差传播模型
=============================================================================
把一个长任务拆成 N 步，每步由 LLM 完成。每步有独立概率 p 出错（模拟 LLM
的概率性失误）。关键设定：

    一旦某步出错，错误会**传递**给后续步骤 —— 后面的步骤是在错误状态上继续推理。

这就是误差传播：单步错误率不高（比如 5%），但 10 步下来"至少错一次"的概率
是 1-(1-0.05)^10 ≈ 40%。长任务之所以容易崩，根源在这里。

=============================================================================
三种缓解策略
=============================================================================
    1. none（裸链）          无校验，错误一路传播
    2. checkpoint（每步校验）每步后检查结果，以概率 d 发现并修复错误
    3. deterministic（关键点用代码）指定步骤改用确定性代码，该步不犯错
       且能**清除之前累积的污染**（因为确定性代码重新计算真实状态）

策略 3 是面经那句"为什么不会一处错后面全错"的答案：
在关键节点插入确定性代码，把概率链切断。

=============================================================================
为什么用固定 seed
=============================================================================
真 LLM 有随机性，一次实验说明不了问题。这里用 random.Random(seed) 做
蒙特卡洛模拟，固定 seed 后跑一百次结果一致 —— 可复现才能当证据。
"""

from __future__ import annotations

import random

# =============================================================================
# 单步执行结果
# =============================================================================

class StepResult:
    """一步的执行结果。"""

    __slots__ = ("step", "errored", "corrupted", "action")

    def __init__(self, step, errored, corrupted, action):
        self.step = step        # 第几步（从 1 开始）
        self.errored = errored  # 这一步本身是否出错
        self.corrupted = corrupted  # 执行完这步后，状态是否处于污染
        self.action = action    # 人读的动作说明

    def __repr__(self):
        return "<Step %d err=%s corrupt=%s %s>" % (
            self.step, self.errored, self.corrupted, self.action)


# =============================================================================
# 核心：跑一条链
# =============================================================================

def run_chain(n_steps, p_error, strategy="none", detect_rate=0.6,
              deterministic_steps=(), rng=None):
    """跑一条 n 步链，返回 (最终是否污染, 逐步结果列表)。

    参数：
        n_steps             总步数
        p_error             每步 LLM 出错概率
        strategy            none / checkpoint / deterministic
        detect_rate         校验策略的检出率（模拟自检不完美）
        deterministic_steps 哪些步改用确定性代码（从 1 开始编号）
        rng                 random.Random 实例；不传就新建一个（不可复现）
    """
    rng = rng or random.Random()

    corrupted = False   # 累积污染状态
    trace = []

    for step in range(1, n_steps + 1):
        # ---- 情况 A：这一步是确定性代码 ----
        if strategy == "deterministic" and step in deterministic_steps:
            # 确定性代码不犯错，且重新计算真实状态 -> 清除之前的污染
            corrupted = False
            trace.append(StepResult(
                step, False, False,
                "确定性代码：重算真实状态，污染清零"))
            continue

        # ---- 情况 B：LLM 步骤 ----
        errored = rng.random() < p_error

        # 错误传播：本步出错 或 之前已污染，都会让状态继续污染
        if errored:
            corrupted = True

        action = "LLM：%s" % ("本步出错" if errored else "正常")

        # ---- 每步校验策略 ----
        if strategy == "checkpoint" and corrupted:
            # 校验以 detect_rate 概率发现污染并修复
            if rng.random() < detect_rate:
                corrupted = False
                action += " → 校验发现并修复"
            else:
                action += " → 校验漏检"

        trace.append(StepResult(step, errored, corrupted, action))

    return corrupted, trace


# =============================================================================
# 蒙特卡洛：统计最终错误率
# =============================================================================

def simulate(n_steps, p_error, strategy="none", trials=10000, seed=42,
             detect_rate=0.6, deterministic_steps=()):
    """跑 trials 条链，统计最终污染率。

    返回 dict：
        final_error_rate  最终错误率 = 污染链数/总链数
        trials            试验次数
        n_steps           步数
        strategy          策略名
    """
    rng = random.Random(seed)
    corrupted_count = 0

    for _ in range(trials):
        final_corrupted, _ = run_chain(
            n_steps, p_error, strategy, detect_rate,
            deterministic_steps, rng)
        if final_corrupted:
            corrupted_count += 1

    return {
        "strategy": strategy,
        "n_steps": n_steps,
        "p_error": p_error,
        "trials": trials,
        "seed": seed,
        "final_error_rate": corrupted_count / trials,
        "corrupted_chains": corrupted_count,
    }
