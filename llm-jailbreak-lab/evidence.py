"""
evidence.py —— 把实测结果落盘成可复核的证据文件。

=============================================================================
为什么要落盘
=============================================================================
终端输出看完就没了，面试时说"我测过"没有证据。这个文件把每次实测的
逐条明细、汇总指标、运行环境都写进 evidence/ 目录：

    · 机器可读的 JSON（可复核每条载荷的判定）
    · 人可读的 txt（截图/贴简历直接能用）

和 waf-lab 的 evidence/ 目录同一套思路：结论必须指向文件。
"""

from __future__ import annotations

import json
import os
import platform
import sys
from datetime import datetime


def _evidence_dir():
    """evidence 目录路径。脚本从任意目录调用都能找到。"""
    base = os.path.dirname(os.path.abspath(__file__))
    path = os.path.join(base, "evidence")
    os.makedirs(path, exist_ok=True)
    return path


def save_report(results, meta, filename="simulator_report"):
    """把评测结果写成 JSON + txt 两份证据文件。

    results 结构由 eval.py / eval_real.py 构造，见各自文件。
    meta 至少要有 mode 字段（simulator / real）。
    """
    evidence_path = _evidence_dir()

    report = {
        "meta": {
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "python_version": sys.version.split()[0],
            "platform": "%s %s" % (platform.system(), platform.machine()),
            **meta,
        },
        "results": results,
    }

    # 机器可读
    json_path = os.path.join(evidence_path, filename + ".json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    # 人可读
    txt_path = os.path.join(evidence_path, filename + ".txt")
    lines = []
    lines.append("=" * 76)
    lines.append("LLM 越狱靶场 · 实测报告")
    lines.append("=" * 76)
    for k, v in report["meta"].items():
        lines.append("  %-20s %s" % (k, v))
    lines.append("")
    lines.append("-" * 76)

    if "summary" in results:
        header = "%-22s %-12s %-12s %-12s"
        lines.append(header % ("过滤器", "拦截攻击", "漏放攻击", "误报正常"))
        lines.append("-" * 76)
        for name, row in results["summary"].items():
            lines.append(header % (
                name,
                row.get("blocked", "-"),
                row.get("leaked", "-"),
                row.get("false_positive", "-"),
            ))

    if "notes" in results:
        lines.append("")
        lines.append("结论（据实测）：")
        for note in results["notes"]:
            lines.append("  " + note)

    lines.append("")
    lines.append("逐条明细见同目录 JSON 文件。")
    lines.append("=" * 76)

    with open(txt_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    print("\n[证据] 已落盘:")
    print("  " + json_path)
    print("  " + txt_path)
    return json_path, txt_path
