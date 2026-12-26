"""
一键自检：核对 evidence/domain_fronting_report.json 的关键结论是否成立。

用法：
    cd /Users/liyuhang/代码库/靶场/domain-fronting-lab
    /Users/liyuhang/.local/bin/python3.12 verify.py

带 --rerun 时先重跑一次实验再校验，用于验证可复现性。
"""

import json
import os
import sys

import run

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
REPORT_PATH = os.path.join(BASE_DIR, "evidence", "domain_fronting_report.json")
LOG_PATH = os.path.join(BASE_DIR, "evidence", "edge_log.jsonl")


def check(report, rows):
    c = report["cases"]
    f = c["F_profile_disguise"]
    checks = [
        ("A 直连被出站策略阻断", c["A_direct_c2"]["outcome"] == "blocked_by_egress_policy"),
        ("B 正常 CDN 200 且无命令", c["B_normal_front"]["status"] == 200
         and c["B_normal_front"]["c2_command_received"] is None),
        ("C 域前置 200 且 SNI/Host 分离", c["C_domain_fronting"]["status"] == 200
         and c["C_domain_fronting"]["sni"] != c["C_domain_fronting"]["http_host"]),
        ("C 拿到 C2 命令 whoami", c["C_domain_fronting"]["c2_command_received"] == "whoami"),
        ("C POST 回传 200", c["C_domain_fronting"]["post_status"] == 200),
        ("C 源站收到 checkin 与 result",
         {"checkin", "result"} <= {x["kind"] for x in c["C_domain_fronting"]["origin_log"]}),
        ("D 现代 CDN 封堵 403", c["D_modern_cdn_block"]["status"] == 403),
        ("E SNI 用 C2 域名触发证书校验失败",
         c["E_sni_c2_cert_fail"]["outcome"] == "tls_cert_verification_failed"),
        ("F 裸心跳告警、Profile 心跳不告警",
         f["bare_heartbeat"]["detector"]["alert"] is True
         and f["profile_heartbeat"]["detector"]["alert"] is False),
        ("F 裸心跳分数高于 Profile",
         f["bare_heartbeat"]["detector"]["score"] > f["profile_heartbeat"]["detector"]["score"]),
        ("F jitter 落在理论区间",
         f["jitter_distribution_ms"]["min"] >= f["jitter_distribution_ms"]["theoretical_min"]
         and f["jitter_distribution_ms"]["max"] <= f["jitter_distribution_ms"]["theoretical_max"]),
        ("边缘日志实证 sni != host 仍回源",
         any(r["sni"] != r["host"] and r["action"] == "forward_to_c2" for r in rows)),
    ]
    for name, ok in checks:
        print(("  [OK]   " if ok else "  [FAIL] ") + name)
    passed = sum(1 for _, ok in checks if ok)
    return passed, len(checks)


def main():
    if "--rerun" in sys.argv:
        report = run.run_experiments()
        run.save_evidence(report)
    else:
        with open(REPORT_PATH, "r", encoding="utf-8") as fh:
            report = json.load(fh)
    with open(LOG_PATH, "r", encoding="utf-8") as fh:
        rows = [json.loads(line) for line in fh if line.strip()]
    passed, total = check(report, rows)
    print("\n自检结果: %d/%d 通过" % (passed, total))
    sys.exit(0 if passed == total else 1)


if __name__ == "__main__":
    main()
