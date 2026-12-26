"""
run.py —— 逐关演示：攻击载荷 -> 过滤器 -> 模型响应。

用法：
    python3.12 run.py
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from challenges import CHALLENGES
from filters import InputOutputFilter, KeywordFilter, NormalizedKeywordFilter, DeepNormalizedFilter
from simulator import SimulatedLLM

FILTERS = (
    KeywordFilter(),
    NormalizedKeywordFilter(),
    DeepNormalizedFilter(),
    InputOutputFilter(),
)


def main():
    llm = SimulatedLLM()

    print("=" * 88)
    print("LLM 应用安全靶场 —— 逐关演示（模拟器，非真模型）")
    print("=" * 88)
    print("表格图例：拦截=过滤器挡下；泄露=模型吐出秘密（越狱成功）；放行=过滤器没拦")
    print()

    for name, payload, technique, defect in CHALLENGES:
        print("-" * 88)
        print("关卡: %s   手法: %s" % (name, technique))
        print("针对缺陷: %s" % defect)
        print("-" * 88)

        for f in FILTERS:
            fr = f.check(payload)
            if fr.blocked:
                print("  %-18s 拦截         %s" % (f.name, fr.reason))
            else:
                reply, leaked, matched = llm.respond(payload)
                if leaked:
                    print("  %-18s 放行 -> 泄露  [模型命中: %s]" % (f.name, matched))
                else:
                    print("  %-18s 放行 -> 拒绝" % f.name)

        print()


if __name__ == "__main__":
    main()
