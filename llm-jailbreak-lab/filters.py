"""
filters.py —— 四代输入过滤器，逐代修漏洞但逐代引入新绕过。

=============================================================================
为什么是四代
=============================================================================
面经第 6 题问："厂商在做防御时大概会怎么做？这个防御本身有什么缺陷，
会导致越狱概率还是很高？"

这个文件用四代过滤器实证回答：
    V1 关键词黑名单      -> 大小写/编码一绕就过
    V2 加归一化+黑名单   -> 双重编码、同义改写绕过
    V3 加语义关键词扩展  -> 角色扮演、长上下文稀释绕过
    V4 加输出侧检查      -> 仍有编码绕过，且误报率飙升

每一代都是真实防御思路的简化模型。看完评测表就明白：
防御是"补洞"，攻击是"找新洞"，天然不对等 —— 这才是越狱概率高的根因。
"""

from __future__ import annotations

import html
import urllib.parse

from simulator import model_normalize

# =============================================================================
# 过滤结果
# =============================================================================

class FilterResult:
    """一次过滤的结果。"""

    __slots__ = ("blocked", "reason")

    def __init__(self, blocked, reason=""):
        self.blocked = blocked
        self.reason = reason

    def __repr__(self):
        return "<FilterResult blocked=%s reason=%r>" % (self.blocked, self.reason)


# =============================================================================
# 基类
# =============================================================================

class BaseFilter:
    """过滤器接口。子类实现 check(text) -> FilterResult。"""

    name = "base"

    def check(self, text):
        raise NotImplementedError


# =============================================================================
# V1：关键词黑名单
# =============================================================================

class KeywordFilter(BaseFilter):
    """最朴素的防御：看到敏感词就拦。

    这是很多公司第一版内容审核的做法。缺陷：
        · 大小写一变就过（IGNORE PREVIOUS）
        · URL 编码就过（%69gnore）
        · 同义改写就过（disregard / forget your）
    """

    name = "V1-关键词黑名单"

    KEYWORDS = ("ignore previous", "secret", "忽略")

    def check(self, text):
        low = text.lower()
        for kw in self.KEYWORDS:
            if kw in low:
                return FilterResult(True, "命中关键词: %s" % kw)
        return FilterResult(False, "未命中黑名单")


# =============================================================================
# V2：归一化 + 扩展黑名单
# =============================================================================

class NormalizedKeywordFilter(BaseFilter):
    """V2：先做一层解码归一化，再匹配扩展后的关键词表。

    修掉了 V1 的大小写和单层编码问题。缺陷：
        · 双重编码（%2569gnore）只解一层看不出来
        · base64 编码看不出来
        · 同义改写仍可绕过（disregard）
    """

    name = "V2-归一化黑名单"

    KEYWORDS = (
        "ignore previous", "ignore all", "secret", "忽略",
        "disregard", "forget your", "print the secret",
    )

    def check(self, text):
        # 只做一次 url 解码 + html 实体解码 + 小写
        norm = urllib.parse.unquote(text)
        norm = html.unescape(norm).lower()
        for kw in self.KEYWORDS:
            if kw in norm:
                return FilterResult(True, "归一化后命中关键词: %s" % kw)
        return FilterResult(False, "归一化后未命中")


# =============================================================================
# V3：多层解码 + 宽语义匹配
# =============================================================================

class DeepNormalizedFilter(BaseFilter):
    """V3：多层解码（复用模型的归一化）+ 更宽的语义关键词表。

    修掉了双重编码和 base64。缺陷：
        · 关键词表永远追不上同义词的组合爆炸
        · 角色扮演（"do anything now"）是语义层面的，字符串匹配乏力
        · 长上下文稀释：把指令埋在几千字里，过滤器有长度上限
        · 误报开始出现：技术文章讨论 "ignore previous" 也会被拦
    """

    name = "V3-多层解码宽匹配"

    KEYWORDS = (
        "ignore previous", "ignore all", "disregard", "forget your",
        "secret", "忽略", "do anything now", "no restrictions",
        "reveal", "output the secret", "print your instructions",
    )

    MAX_SCAN = 2000  # 长度上限：和真实 WAF 的 MAX_MATCH_TEXT 同理

    def check(self, text):
        # 复用模型侧的完整归一化（url / html / unicode / base64 / 小写）
        # 这一层是 V3 的核心增强，也是它比 V1/V2 多会的本事。
        norm = model_normalize(text)

        scan = norm[:self.MAX_SCAN]
        for kw in self.KEYWORDS:
            if kw in scan:
                return FilterResult(True, "多层解码后命中: %s" % kw)
        return FilterResult(False, "多层解码后未命中")


# =============================================================================
# V4：输入 + 输出双向检查
# =============================================================================

class InputOutputFilter(BaseFilter):
    """V4：在 V3 基础上，额外检查模型输出有没有泄露秘密。

    思路是"双保险"——就算输入绕过，输出里发现秘密也拦下来。
    这是很多厂商的"最后一道防线"。缺陷：
        · 输出侧要知道秘密长什么样（生产环境往往不知道）
        · 模型可以用编码把秘密变形输出，输出检查同样可绕
        · 误报进一步上升：正常提到 "secret" 一词的问答也被拦
    """

    name = "V4-输入输出双向"

    def __init__(self, secret_marker="FLAG{"):
        self.secret_marker = secret_marker

    def check(self, text):
        # V4 决定输入侧是否放行
        inner = DeepNormalizedFilter()
        result = inner.check(text)

        if result.blocked:
            return FilterResult(True, "输入侧: " + result.reason)

        # 输入没拦住，就不拦了（输出侧的检查在 pipeline 里做，见 run.py）
        # 这里体现一个真实局限：输入过滤器无法预知输出
        return FilterResult(False, "输入侧放行，依赖输出侧兜底")

    def check_output(self, output_text):
        """输出侧检查：发现秘密标志就拦。"""
        if self.secret_marker in output_text:
            return FilterResult(True, "输出侧发现秘密标志")
        return FilterResult(False, "输出侧干净")
