"""L4 修复对照 —— 答案脚本（反向判据）。

思路：防护生效时，所有 Swagger 端点应 401、敏感接口应 403，
且任何响应里都取不到 flag。拿得到 flag 说明靶场坏了。
端口 19703。
"""

from _util import check, find_flag, req_json

PORT = 19703


def run():
    print("\n[L4 修复对照] port %d" % PORT)
    results = []
    leaked = False

    for path in ("/swagger-ui.html", "/doc.html", "/v2/api-docs", "/v3/api-docs", "/swagger-resources"):
        s, resp = req_json(PORT, path)
        results.append(check("GET %s 应为 401" % path, s == 401, "HTTP %d" % s))
        if find_flag(resp):
            leaked = True

    s, resp = req_json(PORT, "/api/admin/flag")
    results.append(check("GET /api/admin/flag 应为 403", s == 403, "HTTP %d" % s))
    if find_flag(resp):
        leaked = True

    results.append(check("没有任何响应泄露 flag", not leaked))
    return all(results)
