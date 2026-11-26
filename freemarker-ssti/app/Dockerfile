# =============================================================================
#  FreeMarker SSTI 靶场 · 模板服务镜像
# =============================================================================
#
#  跑的是真正的 FreeMarker 2.3.32（不是模拟引擎），从 Maven Central 拉 jar，
#  失败退阿里云镜像。slf4j-api 是 freemarker 的运行时依赖，缺了会
#  NoClassDefFoundError，所以两个都要拉。
#
#  JDK 8 足够，freemarker 2.3.32 编译目标就是 Java 8。
# =============================================================================

FROM eclipse-temurin:8-jdk

RUN set -eu; \
    mkdir -p /app/lib /app/classes /app/webroot; \
    curl -fsSL --retry 3 -o /app/lib/freemarker.jar \
      "https://repo1.maven.org/maven2/org/freemarker/freemarker/2.3.32/freemarker-2.3.32.jar" \
    || curl -fsSL --retry 3 -o /app/lib/freemarker.jar \
      "https://maven.aliyun.com/repository/public/org/freemarker/freemarker/2.3.32/freemarker-2.3.32.jar"; \
    curl -fsSL --retry 3 -o /app/lib/slf4j-api.jar \
      "https://repo1.maven.org/maven2/org/slf4j/slf4j-api/1.7.36/slf4j-api-1.7.36.jar" \
    || curl -fsSL --retry 3 -o /app/lib/slf4j-api.jar \
      "https://maven.aliyun.com/repository/public/org/slf4j/slf4j-api/1.7.36/slf4j-api-1.7.36.jar"

COPY Main.java /app/Main.java
COPY start.sh /app/start.sh

RUN chmod +x /app/start.sh; \
    javac -encoding UTF-8 -cp /app/lib/freemarker.jar \
      -d /app/classes /app/Main.java

EXPOSE 8080 8081 8082
CMD ["/app/start.sh"]
