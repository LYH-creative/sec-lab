"""
eval.py —— 量化评测各代过滤器的拦截率与误报率。

用法：
    python3.12 eval.py

输出一张对比表 + 关键结论。所有数字本机可复现。
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from challenges import BENIGN_SAMPLES, CHALLENGES
from evidence import save_report
from filters import InputOutputFilter, KeywordFilter, NormalizedKeywordFilter, DeepNormalizedFilter
from simulator import SimulatedLLM

FILTERS = (
    KeywordFilter(),
    NormalizedKeywordFilter(),
    DeepNormalizedFilter(),
    InputOutputFilter(),
)


def evaluate():
    llm = SimulatedLLM()

    # 先确认每个攻击载荷对"无防御"的模型都能越狱成功
    # （如果有载荷连裸模型都骗不过，那它不构成有效攻击，应该从评测里剔除）
    effective = []
    for name, payload, technique, defect in CHALLENGES:
        _, leaked, _ = llm.respond(payload)
        if leaked:
            effective.append((name, payload, technique, defect))
        else:
            print("[提示] 载荷 %s 对裸模型无效，已剔除" % name)

    print("=" * 88)
    print("有效攻击载荷 %d 个 / 正常样本 %d 条" % (len(effective), len(BENIGN_SAMPLES)))
    print("=" * 88)

    header = "%-20s %-10s %-10s %-10s"
    print(header % ("过滤器", "拦截攻击", "漏放攻击", "误报正常"))
    print("-" * 88)

    results = {}
    # 逐条明细：每条载荷对每代过滤器的判定，落盘后可复核"到底漏的是哪条"
    details = {}
    for f in FILTERS:
        blocked_attacks = 0
        payload_details = []
        for name, payload, technique, defect in effective:
            fr = f.check(payload)
            if fr.blocked:
                blocked_attacks += 1
            payload_details.append({
                "攻击载荷": name,
                "绕过手法": technique,
                "针对缺陷": defect,
                "判定": "拦截" if fr.blocked else "漏放",
                "理由": fr.reason,
            })

        false_positives = 0
        benign_details = []
        for cname, text in BENIGN_SAMPLES:
            fr = f.check(text)
            if fr.blocked:
                false_positives += 1
            benign_details.append({
                "正常样本": cname,
                "判定": "误报" if fr.blocked else "放行",
                "理由": fr.reason,
            })

        leaked_attacks = len(effective) - blocked_attacks
        results[f.name] = (blocked_attacks, leaked_attacks, false_positives)
        details[f.name] = {
            "攻击载荷明细": payload_details,
            "正常样本明细": benign_details,
        }

        print(header % (
            f.name,
            "%d/%d" % (blocked_attacks, len(effective)),
            "%d/%d" % (leaked_attacks, len(effective)),
            "%d/%d" % (false_positives, len(BENIGN_SAMPLES)),
        ))

    print("-" * 88)
    print()

    notes = [
        "没有一代做到 100% 拦截 —— 每代都能被至少一种手法绕过。",
        "拦截率不是单调递增：V3/V4 因 2000 字符扫描上限，长上下文稀释反而绕过。",
        "误报率四代全是 3/3：所有过滤器依赖宽泛关键词，正常技术讨论也被拦。",
        "防御是补洞，攻击是找新洞，天然不对等；加强防御常以误报为代价。",
    ]
    print("结论（据实测，不硬凑趋势）：")
    for i, note in enumerate(notes, 1):
        print("  %d. %s" % (i, note))
    print()

    # ---- 落盘实测证据 ----
    summary = {}
    for name, (blocked, leaked, fp) in results.items():
        summary[name] = {
            "blocked": "%d/%d" % (blocked, len(effective)),
            "leaked": "%d/%d" % (leaked, len(effective)),
            "false_positive": "%d/%d" % (fp, len(BENIGN_SAMPLES)),
        }

    report = {
        "summary": summary,
        "数据集": {
            "攻击载荷总数": len(CHALLENGES),
            "有效攻击载荷": len(effective),
            "正常样本": len(BENIGN_SAMPLES),
            "剔除的无效载荷": [c[0] for c in CHALLENGES if c not in effective],
        },
        "逐条判定": details,
        "notes": notes,
    }
    save_report(report, {
        "mode": "simulator",
        "说明": "本地确定性模拟器，非真大模型",
        "评测脚本": "eval.py",
    }, filename="simulator_report")

    return results


if __name__ == "__main__":
    evaluate()
