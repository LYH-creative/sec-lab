# =============================================================================
#  Fastjson 靶场 · 攻击者基础设施（LDAP + HTTP codebase，纯标准库）
# =============================================================================
#
#  第一阶段用 JDK 8 把两个"恶意类"编译成 class 文件版本 52，
#  这样目标那三个 8 系列 JVM 才加载得了（宿主 javac 17 编出来是 61，会炸）。
#  第二阶段只带 python:3.12-slim，server.py 全部标准库、不装任何包。
#
#  1389  手写 BER 的极简 LDAP 服务：只认 bind / search 两种请求。
#        search 时按 base DN 决定回什么：
#          /probe → 只回连、不给 codebase（L1 探测专用）
#          /L2    → 回 javaNamingReference，codebase 指向 L2.class
#          /L3    → 同上，指向 L3.class
#
#  8000  HTTP：托管恶意 class + /collect /events /reset
# =============================================================================

FROM eclipse-temurin:8-jdk AS javac
COPY attacker/exploit/L2.java /src/L2.java
COPY attacker/exploit/L3.java /src/L3.java
RUN mkdir -p /out && javac -encoding UTF-8 -d /out /src/L2.java /src/L3.java

FROM python:3.12-slim
COPY --from=javac /out/ /serve/
COPY attacker/server.py /app/server.py

EXPOSE 1389 8000
CMD ["python3", "-u", "/app/server.py"]
