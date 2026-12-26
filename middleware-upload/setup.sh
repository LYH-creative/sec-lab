#!/usr/bin/env bash
# =============================================================================
#  生成 war 包 + 铺 flag + 等待服务就绪
# =============================================================================
#  shell.war 用 Python 标准库 zipfile 现场打包，避免依赖系统 zip/jar。
#  每次启动都重新生成，保证 war 内容是当前 www/shell.jsp 的版本。
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")"

say() { printf '\033[36m[*]\033[0m %s\n' "$*"; }

# 用标准库 zipfile 打 war：shell.jsp 放根，WEB-INF/web.xml 补全（JBoss 解析需要）
python3 - <<'PY'
import zipfile
from pathlib import Path

base = Path(__file__).resolve().parent if '__file__' in globals() else Path('www').resolve().parent
www = base / 'www'
jsp = (www / 'shell.jsp').read_text(encoding='utf-8')
webxml = '''<?xml version="1.0" encoding="UTF-8"?>
<web-app xmlns="http://java.sun.com/xml/ns/javaee"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://java.sun.com/xml/ns/javaee http://java.sun.com/xml/ns/javaee/web-app_2_5.xsd"
         version="2.5">
  <display-name>Middleware Upload Lab</display-name>
</web-app>'''
out = www / 'shell.war'
with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
    z.writestr('shell.jsp', jsp)
    z.writestr('WEB-INF/web.xml', webxml)
print(f'[*] 生成 {out} ({out.stat().st_size} bytes)')
PY

say "等待 WebLogic 控制台（最多 180 秒，amd64 模拟启动较慢）"
for i in $(seq 1 90); do
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 http://127.0.0.1:19501/console 2>/dev/null || true)
    if [ "$code" = "200" ] || [ "$code" = "302" ]; then
        say "WebLogic 就绪（${i} 次探测）"
        break
    fi
    sleep 2
done

say "等待 JBoss JMX Console（最多 120 秒）"
for i in $(seq 1 60); do
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 http://127.0.0.1:19502/jmx-console/ 2>/dev/null || true)
    if [ "$code" = "401" ] || [ "$code" = "200" ]; then
        say "JBoss 就绪（${i} 次探测，401=需认证，正常）"
        break
    fi
    sleep 2
done

say "等待 war 托管站"
for i in $(seq 1 30); do
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 http://127.0.0.1:19503/shell.war 2>/dev/null || true)
    if [ "$code" = "200" ]; then
        say "attacker 就绪"
        break
    fi
    sleep 1
done

echo
say "入口："
cat <<'EOF'
  WebLogic 控制台   http://127.0.0.1:19501/console      weblogic / Oracle@123
  WebLogic WSTC     http://127.0.0.1:19501/ws_utc/config.do
  JBoss JMX         http://127.0.0.1:19502/jmx-console/ admin / vulhub
  war 托管          http://127.0.0.1:19503/shell.war
EOF

echo
say "flag："
for f in flags/*.flag; do printf '  %-20s %s\n' "$(basename "$f")" "$(cat "$f")"; done
