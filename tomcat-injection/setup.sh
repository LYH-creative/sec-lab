#!/usr/bin/env bash
# =============================================================================
#  Tomcat 注入靶场 · 铺 flag / 校验环境
# =============================================================================
#  L2 的 webshell 写入目标是容器内的 webapps/ROOT，用可写层即可，无需铺。
#  L1/L4/L5 的 flag 已由 compose 挂载，L3 的 flag 写死在 web.xml。
#  这个脚本做两件有用的事：
#    1. 重置 attacker 的事件（每关开始前清干净）
#    2. 打印当前五关的入口和 flag 文件清单，方便核对
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")"

say() { printf '\033[36m[*]\033[0m %s\n' "$*"; }

# attacker 的 HTTP 映射到 19202
if curl -fsS --max-time 5 http://127.0.0.1:19202/reset >/dev/null 2>&1; then
    say "attacker 事件已清空"
else
    say "attacker 未就绪，跳过事件清空（容器可能还在启动）"
fi

echo
say "五关入口："
cat <<'EOF'
  L1 SQLi        http://127.0.0.1:19200/sqli?id=1
  L2 PUT shell   PUT http://127.0.0.1:19200/shell.jsp/   (CVE-2017-12615)
  L3 Ghostcat    AJP 127.0.0.1:19201                     (CVE-2020-1938)
  L4 Fastjson    POST http://127.0.0.1:19200/fastjson     + LDAP attacker:1389
  L5 SpEL        POST http://127.0.0.1:19200/spel?expr=...
  attacker 事件  http://127.0.0.1:19202/events
EOF

echo
say "flag 文件："
for f in flags/*.flag; do printf '  %-16s %s\n' "$(basename "$f")" "$(cat "$f")"; done
