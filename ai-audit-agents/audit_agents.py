#!/usr/bin/env python3.12
# -*- coding: utf-8 -*-
"""
多 Agent 代码审计 + 自动打点：最小可跑通实现。

对应面经的四道题
    第 8 题  大模型怎么做代码审计 / 提示词怎么设计
    第 10 题 多 agent 怎么传递信息 / 怎么全自动化
    第 11 题 loop 流程怎么优化
    第 9 题  怎么解决幻觉

架构（三个 agent + 一条消息总线）
    Agent A Scout    读源码，定位 sink，反推出可访问的 URL 和参数
    Agent B Payload  根据漏洞类型生成候选 payload
    Agent C Verify   发真实 HTTP 请求，用响应特征判定是否打穿

关键设计：谁是 AI，谁不是
    A / B 默认用本地确定性规则跑，零配置就能出结果；如果设置了
    LLM_ENDPOINT 和 LLM_API_KEY，则把候选交给大模型做语义增强。
    C 永远是真实 HTTP 请求，绝不让模型"自报战果" —— 这是抑制幻觉
    最有效的一招：模型只负责提出假设，事实由程序验证。

消息传递
    每一轮的产物写成 JSON 文件，放在 pipeline/round_N/ 下。
    人可以直接打开看每个 agent 到底传了什么，也方便复盘。

运行
    python3.12 audit_agents.py
    LLM_ENDPOINT=https://xxx/v1/chat/completions LLM_API_KEY=sk-xxx \
        LLM_MODEL=gpt-4o-mini python3.12 audit_agents.py
"""
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TARGET_FILE = ROOT / "target_app.py"
PIPELINE = ROOT / "pipeline"
BASE_URL = os.environ.get("TARGET_URL", "http://127.0.0.1:8765")
PORT = int(urllib.parse.urlparse(BASE_URL).port or 8765)
MAX_ROUNDS = int(os.environ.get("MAX_ROUNDS", "3"))


# ===================================================================
# 一、LLM 客户端
#
# 只用 urllib，不装 openai 之类的 SDK。OpenAI-compatible 接口都是
# POST /chat/completions + Authorization: Bearer，协议就这么点东西。
# 没配 endpoint 时 enabled=False，A/B 自动回退到本地规则。
# ===================================================================
class LLMClient:
    def __init__(self):
        self.endpoint = os.environ.get("LLM_ENDPOINT", "").strip()
        self.api_key = os.environ.get("LLM_API_KEY", "").strip()
        self.model = os.environ.get("LLM_MODEL", "gpt-4o-mini").strip()
        self.enabled = bool(self.endpoint and self.api_key)

    def complete(self, system_prompt, user_prompt):
        """返回模型文本；失败一律返回 None，让上层回退到本地策略。"""
        if not self.enabled:
            return None

        body = json.dumps(
            {
                "model": self.model,
                "temperature": 0,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            }
        ).encode("utf-8")

        req = urllib.request.Request(
            self.endpoint,
            data=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": "Bearer " + self.api_key,
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=40) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            return data["choices"][0]["message"]["content"].strip()
        except Exception as exc:
            print(f"  [llm] 调用失败，回退本地策略：{type(exc).__name__}: {exc}")
            return None


def extract_json(text):
    """模型常在 JSON 外面套 ```json 代码块，这里剥掉再解析。"""
    if not text:
        return None
    cleaned = text.strip()
    cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", cleaned)
    start, end = cleaned.find("["), cleaned.rfind("]")
    if start == -1 or end <= start:
        start, end = cleaned.find("{"), cleaned.rfind("}")
    if start == -1 or end <= start:
        return None
    try:
        return json.loads(cleaned[start : end + 1])
    except json.JSONDecodeError:
        return None


# ===================================================================
# 二、消息总线
#
# 所有 agent 只通过文件交换信息，不共享内存变量。好处是：
#   1. 中间结果落盘，幻觉可追溯；
#   2. 任何一个 agent 挂了，可以从磁盘接着跑；
#   3. 面试时可以直接展示 "agent 之间怎么传信息"。
# ===================================================================
class Bus:
    def __init__(self):
        if not PIPELINE.exists():
            PIPELINE.mkdir()

    def write(self, round_no, stage, data):
        folder = PIPELINE / f"round_{round_no}"
        if not folder.exists():
            folder.mkdir()
        path = folder / f"{stage}.json"
        envelope = {
            "agent": stage,
            "round": round_no,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "data": data,
        }
        path.write_text(json.dumps(envelope, ensure_ascii=False, indent=2), encoding="utf-8")
        return path

    def read(self, round_no, stage):
        path = PIPELINE / f"round_{round_no}" / f"{stage}.json"
        if not path.exists():
            return None
        return json.loads(path.read_text(encoding="utf-8"))["data"]

    def load_state(self):
        path = PIPELINE / "state.json"
        if path.exists():
            return json.loads(path.read_text(encoding="utf-8"))
        return {"seen_payloads": [], "confirmed": [], "rounds_run": 0}

    def save_state(self, state):
        (PIPELINE / "state.json").write_text(
            json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8"
        )


def payload_key(endpoint, param, value):
    """去重用的指纹，避免 B 反复生成同一个 payload 浪费轮次。"""
    raw = f"{endpoint}|{param}|{value}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


# ===================================================================
# 三、Agent A：静态审计
#
# 两步：
#   1. 本地正则扫 sink，拿到 行号 -> 函数 -> 参数 -> URL 的映射；
#   2. 如果开了 LLM，把这段源码交给模型判断"是否真的可控"，
#      但模型说 exploitable 之前，程序已经先确认过 sink/函数/路由
#      在源码里真实存在。这就是 grounding：不让模型凭空编事实。
# ===================================================================
SINK_PATTERNS = [
    (r"os\.popen\s*\(", "command_injection"),
    (r"subprocess\.[a-z_]+\s*\(", "command_injection"),
    # 负向后瞻：opener.open(req) 是发 HTTP，不是打开文件，别误伤
    (r"(?<!\.)\bopen\s*\(", "path_traversal"),
    (r"\.execute\s*\(", "sql_injection"),
]
ROUTE_RE = re.compile(r'"(/[^"]+)"\s*:\s*"(\w+)"')
PARAM_RE = re.compile(
    r'(?:params\.get|request\.args\.get|request\.GET\.get|'
    r'request\.form\.get|query_params\.get)\(\s*"([^"]+)"'
)
# 支持缩进的类方法 —— 真实项目里 sink 大多在方法里，不是顶层函数
FUNC_RE = re.compile(r"^[ \t]*def\s+(\w+)\s*\(", re.M)


class ScoutAgent:
    def __init__(self, llm):
        self.llm = llm

    def run(self, round_no, bus, source_file=None):
        # source_file 不传就扫默认靶子；传了就能扫任意项目源码。
        # 真实项目通常没有靶子那种 ROUTES 表，所以下面不再强制要求路由映射。
        target = Path(source_file) if source_file else TARGET_FILE
        source = target.read_text(encoding="utf-8")
        lines = source.splitlines()
        routes = {func: url for url, func in ROUTE_RE.findall(source)}
        findings = []

        for lineno, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            for pattern, vuln in SINK_PATTERNS:
                if not re.search(pattern, line):
                    continue

                # 往上找最近的 def，就是 sink 所在函数；同时记住它的起始行，
                # 这样下面取函数体时不会跨到下一个函数去（上一版就是栽在这）
                func = None
                func_start = None
                for i in range(lineno - 1, -1, -1):
                    m = FUNC_RE.match(lines[i])
                    if m:
                        func = m.group(1)
                        func_start = i
                        break
                if func is None:
                    continue

                # 函数体 = 从 def 行到下一个顶层 def 之前。
                # 用真实边界而不是"往下 8 行"，避免把隔壁函数的参数认进来。
                func_end = len(lines)
                for j in range(func_start + 1, len(lines)):
                    if FUNC_RE.match(lines[j]):
                        func_end = j
                        break
                body = "\n".join(lines[func_start:func_end])
                params = PARAM_RE.findall(body)
                param_source = "http_get"
                if not params:
                    # 真实项目未必用 request.args.get；退而求其次，
                    # 从 sink 调用本身推断变量名（如 open(path) -> path）
                    m = re.search(
                        r"(?:open|execute|popen)\s*\(\s*([A-Za-z_]\w*)", line
                    )
                    if m and m.group(1) != "self":
                        params = [m.group(1)]
                        param_source = "inferred_from_sink"
                if not params:
                    continue

                finding = {
                    "id": f"{vuln}_{func}",
                    "vuln": vuln,
                    "sink": stripped[:90],
                    "line": lineno,
                    "function": func,
                    "endpoint": routes.get(func),
                    "file": str(target),
                    "param": params[0],
                    "param_source": param_source,
                    "exploitable": True,
                    "source": "local_rule",
                }

                # LLM 语义增强：只判断"这个 sink 是否真被用户控制"，
                # 不让它编造行号、URL 或漏洞类型 —— 那些已由程序锁定。
                if self.llm.enabled:
                    verdict = self._ask_llm(finding, body)
                    if verdict is not None:
                        finding["exploitable"] = bool(verdict.get("exploitable", True))
                        finding["reason"] = verdict.get("reason", "")
                        finding["source"] = "llm+grounding"
                findings.append(finding)
                break

        if bus is not None:
            bus.write(round_no, "a_findings", findings)
        return findings

    def _ask_llm(self, finding, body):
        system = (
            "你是代码审计助手。只输出 JSON：{\"exploitable\": true/false, "
            "\"reason\": \"一句话理由\"}。不要输出其他文字。"
        )
        user = (
            f"漏洞类型：{finding['vuln']}\n"
            f"sink 所在代码（第 {finding['line']} 行）：\n{body}\n\n"
            "判断：这个 sink 的输入是否来自 HTTP 请求参数且未经有效校验？"
        )
        answer = self.llm.complete(system, user)
        parsed = extract_json(answer)
        return parsed if isinstance(parsed, dict) else None


# ===================================================================
# 四、Agent B：生成 payload
#
# 本地模板覆盖三类漏洞。上一轮失败的 payload 会作为 feedback 传进来，
# 生成"变异版本"——这是 loop 优化里的失败回退：不原地重试同一个，
# 而是换编码/换语法再试。
# ===================================================================
TEMPLATES = {
    "command_injection": ["; id", "| id", "; echo PWNED", "$(id)"],
    "path_traversal": ["/etc/passwd", "../../etc/passwd", "/etc/hostname"],
    "sql_injection": ["1 OR 1=1", "0 OR 1=1", "1 OR 1=1 --"],
}
MUTATIONS = {
    "command_injection": ["; id", "; echo PWNED", "| id"],
    "path_traversal": ["/etc/passwd", "..%2f..%2fetc%2fpasswd"],
    "sql_injection": ["1 OR 1=1", "1 OR 1=1 --", "0 OR 1=1 --"],
}


class PayloadAgent:
    def __init__(self, llm):
        self.llm = llm

    def run(self, round_no, bus, findings, state, failures):
        seen = set(state["seen_payloads"])
        confirmed = set(state["confirmed"])
        candidates = []

        for finding in findings:
            if not finding.get("exploitable", True):
                continue
            # 没有已知 URL 的 finding 只能报告，不能自动打（真实项目常见）
            if not finding.get("endpoint"):
                continue
            if finding["id"] in confirmed:
                continue

            values = []
            if round_no == 1:
                values.extend(TEMPLATES.get(finding["vuln"], []))
            else:
                # 后续轮次：先看失败样本的反馈，再补模板变异
                values.extend(MUTATIONS.get(finding["vuln"], []))

            if self.llm.enabled:
                values.extend(self._ask_llm(finding, failures))

            for value in values:
                if not isinstance(value, str) or not value:
                    continue
                key = payload_key(finding["endpoint"], finding["param"], value)
                if key in seen:
                    continue
                seen.add(key)
                state["seen_payloads"].append(key)
                candidates.append(
                    {
                        "finding_id": finding["id"],
                        "vuln": finding["vuln"],
                        "endpoint": finding["endpoint"],
                        "param": finding["param"],
                        "value": value,
                        "key": key,
                        "round": round_no,
                    }
                )

        bus.write(round_no, "b_payloads", candidates)
        return candidates

    def _ask_llm(self, finding, failures):
        system = (
            "你是 payload 生成助手。只输出 JSON 数组，元素是字符串，"
            "例如 [\"payload1\", \"payload2\"]。不要输出解释文字。"
        )
        recent = [f["value"] for f in failures[-3:]] if failures else []
        user = (
            f"目标漏洞类型：{finding['vuln']}\n"
            f"URL：{finding['endpoint']}  参数：{finding['param']}\n"
            f"已失败样本（不要重复）：{json.dumps(recent, ensure_ascii=False)}\n"
            "给出 3 个新的、语法不同的测试 payload。"
        )
        parsed = extract_json(self.llm.complete(system, user))
        return [v for v in parsed if isinstance(v, str)] if isinstance(parsed, list) else []


# ===================================================================
# 五、Agent C：真实验证
#
# 判定标准全部来自真实 HTTP 响应，模型不参与。这一步是整个系统
# 不产生"幻觉战报"的根本原因。
# ===================================================================
def judge(vuln, body):
    if vuln == "command_injection":
        return ("uid=" in body or "PWNED" in body), "响应中出现命令执行回显"
    if vuln == "path_traversal":
        # 不写死 Linux 的 root:x:0:0 —— macOS 上是 root:*:0:0。
        # 用正则匹配任意密码占位符，跨平台都能判定。
        ok = bool(re.search(r"root:[^:]*:0:0:", body))
        return ok, ("响应中出现 passwd 的 root 行" if ok else "未出现 passwd 的 root 行")
    if vuln == "sql_injection":
        try:
            count = json.loads(body).get("count", 0)
        except Exception:
            count = 0
        return (count >= 3), f"查询返回 {count} 行（正常应为 1 行）"
    return False, "无判定规则"


class VerifyAgent:
    def run(self, round_no, bus, candidates):
        results = []
        for item in candidates:
            query = urllib.parse.urlencode({item["param"]: item["value"]})
            url = f"{BASE_URL}{item['endpoint']}?{query}"
            record = dict(item)
            try:
                with urllib.request.urlopen(url, timeout=5) as resp:
                    record["status"] = resp.status
                    body = resp.read().decode("utf-8", errors="replace")
                ok, reason = judge(item["vuln"], body)
                record["confirmed"] = ok
                record["evidence"] = reason
                record["snippet"] = body[:160]
            except urllib.error.HTTPError as exc:
                record.update(status=exc.code, confirmed=False, evidence="HTTP 错误")
            except Exception as exc:
                record.update(status=0, confirmed=False, evidence=f"请求失败：{type(exc).__name__}")
            results.append(record)

        bus.write(round_no, "c_results", results)
        return results


# ===================================================================
# 六、编排器
#
# loop 优化的四条规则全在这里：
#   1. A 只在第 1 轮跑 —— 源码没变就别重复喂模型；
#   2. payload 指纹去重 —— 不重复打同一个；
#   3. 已确认的 finding 直接跳过 —— 打穿即收手；
#   4. 轮次预算上限 —— 绝不无限循环。
# ===================================================================
def port_open():
    try:
        with socket.create_connection(("127.0.0.1", PORT), timeout=0.5):
            return True
    except OSError:
        return False


def ensure_target():
    if port_open():
        print("[setup] 靶子已在运行，直接复用")
        return None
    proc = subprocess.Popen(
        [sys.executable, str(TARGET_FILE)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for _ in range(30):
        if port_open():
            print("[setup] 靶子已启动")
            return proc
        time.sleep(0.1)
    proc.terminate()
    raise RuntimeError("靶子启动失败，请检查端口占用")


def main(resume=False):
    llm = LLMClient()
    bus = Bus()
    print(f"[setup] LLM 增强：{'开启 (' + llm.model + ')' if llm.enabled else '关闭（本地规则模式）'}")

    proc = ensure_target()
    # 默认每轮演示都从干净状态开始；显式 --resume 才接着上次的去重记录跑。
    if resume:
        state = bus.load_state()
    else:
        state = {"seen_payloads": [], "confirmed": [], "rounds_run": 0}
        bus.save_state(state)
    findings = []
    all_results = []

    try:
        for round_no in range(1, MAX_ROUNDS + 1):
            print(f"\n===== 第 {round_no} 轮 =====")

            if round_no == 1 or not findings:
                findings = ScoutAgent(llm).run(round_no, bus)
                print(f"[A] 审计出 {len(findings)} 个可疑入口：")
                for f in findings:
                    print(f"    - {f['endpoint']}?{f['param']}=  ({f['vuln']}, 第 {f['line']} 行)")

            failures = [r for r in all_results if not r.get("confirmed")]
            candidates = PayloadAgent(llm).run(round_no, bus, findings, state, failures)
            print(f"[B] 生成 {len(candidates)} 个 payload（累计去重 {len(state['seen_payloads'])} 个）")

            results = VerifyAgent().run(round_no, bus, candidates)
            all_results.extend(results)
            hits = [r for r in results if r.get("confirmed")]
            for r in hits:
                if r["finding_id"] not in state["confirmed"]:
                    state["confirmed"].append(r["finding_id"])
            for r in results:
                print(f"    {'HIT ' if r['confirmed'] else 'miss'} "
                      f"{r['endpoint']}?{r['param']}={r['value']}  {r['evidence']}")

            state["rounds_run"] = round_no
            bus.save_state(state)
            bus.write(round_no, "state_snapshot", state)

            # 终止条件：所有 finding 都打穿，就提前收手
            live = [f for f in findings if f.get("exploitable", True)]
            if live and all(f["id"] in state["confirmed"] for f in live):
                print(f"\n[stop] 第 {round_no} 轮已全部确认，提前终止")
                break
    finally:
        if proc is not None:
            proc.terminate()
            proc.wait(timeout=5)

    confirmed = [r for r in all_results if r.get("confirmed")]
    report = {
        "rounds": state["rounds_run"],
        "findings": len(findings),
        "payloads_tried": len(all_results),
        "confirmed_count": len({r["finding_id"] for r in confirmed}),
        "confirmed": [
            {
                "endpoint": r["endpoint"],
                "param": r["param"],
                "payload": r["value"],
                "evidence": r["evidence"],
            }
            for r in confirmed
        ],
        "artifacts": str(PIPELINE),
    }
    report_path = PIPELINE / "report.json"
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    print("\n===== 最终报告 =====")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    print(f"\n全部中间消息在：{PIPELINE}")


def scan_mode(target):
    """只跑 Agent A 扫任意源码，不做自动打点（真实项目没有 URL 映射）。"""
    llm = LLMClient()
    p = Path(target)
    if not p.exists():
        print(f"[scan] 目标不存在：{target}")
        return

    files = [p] if p.is_file() else sorted(p.rglob("*.py"))
    files = [f for f in files if "__pycache__" not in str(f) and "backups" not in str(f)]
    print(f"[scan] LLM 增强：{'开启' if llm.enabled else '关闭'}，待扫描文件 {len(files)} 个")

    all_findings = []
    for path in files:
        try:
            all_findings.extend(ScoutAgent(llm).run(0, None, source_file=path))
        except Exception as exc:
            print(f"  [skip] {path.name}: {type(exc).__name__}")

    live = [f for f in all_findings if f.get("exploitable", True)]
    print(f"[scan] 共定位 {len(all_findings)} 个 sink，判定可利用 {len(live)} 个：")
    for f in all_findings:
        mark = "KEEP" if f.get("exploitable", True) else "DROP"
        reason = f.get("reason", "")
        print(
            f"  [{mark}] {Path(f['file']).name}:{f['line']}  {f['vuln']}  "
            f"in {f['function']}()  param={f['param']} ({f['param_source']})"
            + (f"  reason={reason[:70]}" if reason else "")
        )
    print("[scan] 注意：命中 sink 不代表有漏洞，需要确认输入是否用户可控。")

    out = PIPELINE / "scan_report.json"
    if not PIPELINE.exists():
        PIPELINE.mkdir()
    out.write_text(
        json.dumps(all_findings, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(f"[scan] 明细：{out}")


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "--scan":
        scan_mode(sys.argv[2])
    elif "--resume" in sys.argv:
        main(resume=True)
    else:
        main()
