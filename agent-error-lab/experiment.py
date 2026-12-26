"""
experiment.py —— 批量实验：误差传播曲线 + 三种策略对比 + 证据落盘。

用法：
    python3.12 experiment.py

输出两张表 + 落盘 evidence/ 证据文件。
"""

from __future__ import annotations

import json
import os
import platform
import sys
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from chain import simulate

P_ERROR = 0.1          # 每步 LLM 出错概率
TRIALS = 10000         # 每组蒙特卡洛次数
SEED = 42              # 固定 seed，可复现
DETECT_RATE = 0.6      # 校验检出率


def evidence_dir():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "evidence")
    os.makedirs(path, exist_ok=True)
    return path


def run_experiments():
    # ---- 实验一：步数扫描（裸链）----
    # 看错误率怎么随步数恶化：理论 1-(1-p)^n
    step_scan = []
    for n in (1, 2, 3, 5, 8, 10, 15, 20):
        r = simulate(n, P_ERROR, "none", TRIALS, SEED)
        theoretical = 1 - (1 - P_ERROR) ** n
        step_scan.append({
            "步数": n,
            "模拟错误率": round(r["final_error_rate"], 4),
            "理论错误率": round(theoretical, 4),
        })

    # ---- 实验二：策略对比（固定 10 步）----
    n = 10
    strategies = {}

    # 裸链
    strategies["裸链"] = simulate(n, P_ERROR, "none", TRIALS, SEED)

    # 每步校验
    strategies["每步校验"] = simulate(
        n, P_ERROR, "checkpoint", TRIALS, SEED,
        detect_rate=DETECT_RATE)

    # 确定性节点：分别在 1/3/5/10 步插一个，看保护范围
    det_by_position = {}
    for pos in (1, 3, 5, 10):
        r = simulate(
            n, P_ERROR, "deterministic", TRIALS, SEED,
            deterministic_steps=(pos,))
        det_by_position["第%d步插1个" % pos] = round(r["final_error_rate"], 4)

    # 确定性节点：每步都用（全部确定性）
    strategies["全确定性"] = simulate(
        n, P_ERROR, "deterministic", TRIALS, SEED,
        deterministic_steps=tuple(range(1, n + 1)))

    return step_scan, strategies, det_by_position


def main():
    step_scan, strategies, det_by_position = run_experiments()

    print("=" * 84)
    print("Agent 误差传播实验 · 每步出错率 p=%.2f · 每组 %d 次 · seed=%d" % (
        P_ERROR, TRIALS, SEED))
    print("=" * 84)

    print("\n【实验一】裸链错误率随步数增长（对照理论值 1-(1-p)^n）")
    print("-" * 84)
    print("%-8s %-14s %-14s" % ("步数", "模拟错误率", "理论错误率"))
    for row in step_scan:
        print("%-8d %-14.4f %-14.4f" % (
            row["步数"], row["模拟错误率"], row["理论错误率"]))

    print("\n【实验二】10 步链，三种策略对比")
    print("-" * 84)
    print("%-16s %-14s" % ("策略", "最终错误率"))
    for name in ("裸链", "每步校验", "全确定性"):
        r = strategies[name]
        print("%-16s %-14.4f" % (name, r["final_error_rate"]))

    print("\n【实验三】10 步链，插 1 个确定性节点在不同位置")
    print("-" * 84)
    print("%-20s %-14s" % ("配置", "最终错误率"))
    for name, rate in det_by_position.items():
        print("%-20s %-14.4f" % (name, rate))

    print("\n结论（据实测）：")
    print("  1. 裸链错误率随步数指数上升，和理论值 1-(1-p)^n 吻合。")
    print("  2. 每步校验把错误率压低，但检出率 0.6 不完美，仍有漏检。")
    print("  3. 确定性节点能清除之前的污染并切断传播；插得越靠后，保护范围越大。")
    print("  4. 全确定性（每步都用代码）错误率为 0 —— 该任务没有不确定性。")
    print("  5. 面经第 4 题答案：不是不会错，是在关键节点用确定性机制切断了传播链。")

    # ---- 落盘证据 ----
    report = {
        "参数": {
            "每步出错率": P_ERROR,
            "蒙特卡洛次数": TRIALS,
            "seed": SEED,
            "校验检出率": DETECT_RATE,
        },
        "实验一_步数扫描": step_scan,
        "实验二_策略对比": {
            name: {
                "最终错误率": round(r["final_error_rate"], 4),
                "污染链数": r["corrupted_chains"],
                "总链数": r["trials"],
            }
            for name, r in strategies.items()
        },
        "实验三_确定性节点位置": det_by_position,
        "说明": "蒙特卡洛模拟，非真 LLM；seed 固定故结果可复现",
    }

    meta = {
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "python_version": sys.version.split()[0],
        "platform": "%s %s" % (platform.system(), platform.machine()),
        "mode": "monte-carlo-simulation",
        "实验脚本": "experiment.py",
    }

    path = evidence_dir()
    json_path = os.path.join(path, "error_propagation_report.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump({"meta": meta, "results": report}, f,
                  ensure_ascii=False, indent=2)

    txt_path = os.path.join(path, "error_propagation_report.txt")
    with open(txt_path, "w", encoding="utf-8") as f:
        f.write("=" * 76 + "\n")
        f.write("Agent 误差传播实验 · 实测报告\n")
        f.write("=" * 76 + "\n")
        for k, v in meta.items():
            f.write("  %-20s %s\n" % (k, v))
        f.write("\n" + "-" * 76 + "\n")
        f.write("裸链错误率随步数增长：\n")
        for row in step_scan:
            f.write("  %2d步  模拟 %.4f  理论 %.4f\n" % (
                row["步数"], row["模拟错误率"], row["理论错误率"]))
        f.write("\n10步链策略对比：\n")
        for name, r in strategies.items():
            f.write("  %-12s %.4f\n" % (name, r["final_error_rate"]))
        f.write("\n" + "=" * 76 + "\n")

    print("\n[证据] 已落盘:")
    print("  " + json_path)
    print("  " + txt_path)


if __name__ == "__main__":
    main()
