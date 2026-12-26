#!/usr/bin/env sh
# =============================================================================
#  同一个容器里起三个 JVM，唯一差别是 fastjson 版本和 JVM 开关
# =============================================================================
set -eu

# 19600 —— 1.2.24，autoType 完全开放。L1 探测 / L2 完整 RCE。
java -Dcom.sun.jndi.ldap.object.trustURLCodebase=true \
     -cp /app/lib/fastjson-1.2.24.jar:/app/classes \
     Main 19600 1.2.24-vuln &

# 19601 —— 1.2.47，已有 autoType 黑名单但可绕过。L3 用 java.lang.Class 绕过。
java -Dcom.sun.jndi.ldap.object.trustURLCodebase=true \
     -cp /app/lib/fastjson-1.2.47.jar:/app/classes \
     Main 19601 1.2.47-bypass &

# 19602 —— 1.2.83，safeMode 直接从根上禁掉 autoType。L4 对照，应该打不通。
java -Dcom.sun.jndi.ldap.object.trustURLCodebase=false \
     -Dfastjson.parser.safeMode=true \
     -cp /app/lib/fastjson-1.2.83.jar:/app/classes \
     Main 19602 1.2.83-safeMode &

echo "[app] 3 JVM started: 19600 / 19601 / 19602"
wait
