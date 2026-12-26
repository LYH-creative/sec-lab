# =============================================================================
#  Fastjson 靶场 · 被攻击的应用（一个容器里跑三个不同配置的 JVM）
# =============================================================================
#
#  三个进程共用同一份 Main.class，差别只在 classpath 里的 fastjson 版本
#  和 start.sh 里的 JVM 开关：
#    19600  fastjson 1.2.24 + trustURLCodebase=true  → L1 探测 / L2 完整 RCE
#    19601  fastjson 1.2.47 + trustURLCodebase=true  → L3 autoType 绕过
#    19602  fastjson 1.2.83 + safeMode=true          → L4 修复对照
#
#  1.2.24 的 jar 直接复用仓库里已有的一份（tomcat-injection/deps），
#  1.2.47 / 1.2.83 构建时从 Maven Central 拉，失败自动退阿里云镜像。
#  没有把 jar 全塞进仓库，沿用 deserialization/java 的约定。
#
#  关于 trustURLCodebase：JDK 8u191 之后默认禁止 JNDI 从远程 codebase
#  加载类。现在能拉到的 eclipse-temurin:8-jdk 都远新于 8u191，所以想
#  复现 2019 年那种「一个 JSON 直接 RCE」，必须显式把开关打开。
#  这不是作弊，是还原当年的 JDK 环境。
# =============================================================================

FROM eclipse-temurin:8-jdk

RUN set -eu; mkdir -p /app/lib /app/classes

# 1.2.24 用本地 jar（离线也能构建这一版）
COPY deps/fastjson-1.2.24.jar /app/lib/fastjson-1.2.24.jar

# 1.2.47 / 1.2.83 从 Maven 拉，主站失败退阿里云
RUN set -eu; \
    for v in 1.2.47 1.2.83; do \
      f="/app/lib/fastjson-$v.jar"; \
      curl -fsSL --retry 3 -o "$f" \
        "https://repo1.maven.org/maven2/com/alibaba/fastjson/$v/fastjson-$v.jar" \
      || curl -fsSL --retry 3 -o "$f" \
        "https://maven.aliyun.com/repository/public/com/alibaba/fastjson/$v/fastjson-$v.jar"; \
    done; \
    ls -lh /app/lib/

COPY app/Main.java /app/Main.java

# 用 1.2.24 编译即可 —— 三个版本对业务代码的 API 完全一致
RUN javac -encoding UTF-8 -cp /app/lib/fastjson-1.2.24.jar \
        -d /app/classes /app/Main.java

COPY app/start.sh /app/start.sh
RUN chmod +x /app/start.sh

EXPOSE 19600 19601 19602
CMD ["/app/start.sh"]
