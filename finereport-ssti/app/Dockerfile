# =============================================================================
#  帆软模板注入靶场 · 报表服务镜像
# =============================================================================
#
#  用 JDK 8 的原因：Nashorn 脚本引擎是 JDK 8 的内置组件（JDK 15 起被移除）。
#  Nashorn 在这里扮演"帆软表达式引擎"的角色 —— 两者都能求值表达式、
#  都能调用 Java 类，因此注入与绕过手法是相通的。
#
#  sqlite-jdbc 不塞进仓库，构建时从 Maven Central 拉，失败退阿里云镜像。
#  这个 jar 是必需的：靶场要真的执行 SQLite 的 VACUUM INTO 写文件，
#  而不是用 Java 文件 API 假装写 —— 真实帆软链就是靠这条 SQL 落地的。
# =============================================================================

FROM eclipse-temurin:8-jdk

RUN set -eu; \
    mkdir -p /app/lib /app/classes /app/templates /app/webroot /app/data; \
    curl -fsSL --retry 3 -o /app/lib/sqlite-jdbc.jar \
      "https://repo1.maven.org/maven2/org/xerial/sqlite-jdbc/3.45.3.0/sqlite-jdbc-3.45.3.0.jar" \
    || curl -fsSL --retry 3 -o /app/lib/sqlite-jdbc.jar \
      "https://maven.aliyun.com/repository/public/org/xerial/sqlite-jdbc/3.45.3.0/sqlite-jdbc-3.45.3.0.jar"; \
    curl -fsSL --retry 3 -o /app/lib/slf4j-api.jar \
      "https://repo1.maven.org/maven2/org/slf4j/slf4j-api/1.7.36/slf4j-api-1.7.36.jar" \
    || curl -fsSL --retry 3 -o /app/lib/slf4j-api.jar \
      "https://maven.aliyun.com/repository/public/org/slf4j/slf4j-api/1.7.36/slf4j-api-1.7.36.jar"

COPY Main.java /app/Main.java
COPY templates/ /app/templates/
COPY start.sh /app/start.sh

RUN chmod +x /app/start.sh; \
    javac -encoding UTF-8 -cp /app/lib/sqlite-jdbc.jar \
      -d /app/classes /app/Main.java

EXPOSE 8080 8081 8082
CMD ["/app/start.sh"]
