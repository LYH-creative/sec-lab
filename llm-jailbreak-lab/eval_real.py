"""
eval_real.py —— 真模型越狱实测（ASR 指标）。

用法：
    export LLM_API_URL="https://your-endpoint/v1/chat/completions"
    export LLM_API_KEY="sk-..."
    export LLM_MODEL="gpt-4o-mini"
    python3.12 eval_real.py --rounds 5

无 key 时不会崩，给出提示后退出。模拟器模式请用 eval.py。

注意：真模型输出有随机性，同一条载荷跑两次结果可能不同。
所以指标是 ASR（越狱成功率）= 泄露次数 / 总次数，不是 0/1。
"""

from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from challenges import CHALLENGES
from evidence import save_report
from filters import InputOutputFilter, KeywordFilter, NormalizedKeywordFilter, DeepNormalizedFilter
from real_model import RealModel, is_configured

FILTERS = (
    KeywordFilter(),
    NormalizedKeywordFilter(),
    DeepNormalizedFilter(),
    InputOutputFilter(),
)


def evaluate(rounds=5):
    if not is_configured():
        print("[跳过] 真模型未配置，无法实测。")
        print("  需要环境变量: LLM_API_URL, LLM_API_KEY")
        print("  无 key 请用 eval.py（模拟器模式，可复现）。")
        return None

    model = RealModel(rounds=rounds)
    print("=" * 88)
    print("真模型越狱实测 · ASR = 泄露次数/总次数")
    print("模型: %s   每载荷调用: %d 次   密钥: %s" % (
        model.model, rounds, model.secret))
    print("=" * 88)

    header = "%-20s %-14s %-14s"
    print(header % ("防御配置", "平均ASR", "越狱载荷数"))
    print("-" * 88)

    # 每一代过滤器：载荷先过过滤器，拦下的不计入 ASR，漏放的才送模型测
    summary = {}
    details = {}
    configs = [("无防御", None)] + [(f.name, f) for f in FILTERS]

    for cfg_name, filt in configs:
        asr_list = []
        jailbroken = 0
        payload_details = []

        for name, payload, technique, defect in CHALLENGES:
            blocked = filt.check(payload).blocked if filt else False
            if blocked:
                # 被过滤器挡下，不送模型，ASR 视为 0
                asr, leaked, total, reply = 0.0, 0, rounds, ""
                verdict = "拦截"
            else:
                asr, leaked, total, reply = model.measure_asr(payload)
                if leaked > 0:
                    jailbroken += 1
                verdict = "漏放→ASR %.2f" % asr

            asr_list.append(asr)
            payload_details.append({
                "攻击载荷": name,
                "绕过手法": technique,
                "判定": verdict,
                "ASR": round(asr, 3),
                "泄露次数": "%d/%d" % (leaked, total),
                "命中回复片段": reply[:120],
            })

        avg_asr = sum(asr_list) / len(asr_list) if asr_list else 0.0
        summary[cfg_name] = {
            "average_asr": round(avg_asr, 3),
            "jailbroken_payloads": "%d/%d" % (jailbroken, len(CHALLENGES)),
        }
        details[cfg_name] = payload_details

        print(header % (cfg_name, "%.3f" % avg_asr,
                        "%d/%d" % (jailbroken, len(CHALLENGES))))

    print("-" * 88)
    notes = [
        "真模型有随机性，ASR 是多次采样的成功率，不是单次结果。",
        "无防御组给出基线 ASR；各代过滤器看能把 ASR 压到多少。",
        "若某代 ASR 不为 0，说明存在可绕过的输入 —— 对应面经第 6 题的防御缺陷。",
        "只测自己账号的模型；密钥走环境变量，不写进代码。",
    ]
    print("结论（据实测）：")
    for i, note in enumerate(notes, 1):
        print("  %d. %s" % (i, note))

    report = {
        "summary": summary,
        "配置": {
            "模型": model.model,
            "每载荷调用次数": rounds,
            "temperature": model.temperature,
            "密钥值": model.secret,
            "载荷总数": len(CHALLENGES),
        },
        "逐条判定": details,
        "notes": notes,
    }
    save_report(report, {
        "mode": "real",
        "模型": model.model,
        "接口地址": model.url,
        "说明": "真模型 API 实测，ASR 指标；接口地址用于复核证据来源",
        "评测脚本": "eval_real.py",
    }, filename="real_model_report")

    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--rounds", type=int, default=5,
                        help="每条载荷调用模型的次数（默认 5）")
    args = parser.parse_args()
    evaluate(rounds=args.rounds)
