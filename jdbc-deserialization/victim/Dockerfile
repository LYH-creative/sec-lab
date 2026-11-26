# =============================================================================
#  受害者镜像：JDK 8 + 两个版本的 Connector/J + commons-collections 3.1
#  三个容器共用这一份镜像，用 MODE 环境变量切换驱动和校验逻辑。
# =============================================================================

FROM eclipse-temurin:8-jdk

WORKDIR /app
RUN mkdir -p /app/lib /app/classes /app/out && chmod 777 /app/out

# 8.0.19 用于 ServerStatusDiffInterceptor 链；5.1.40 是 detectCustomCollations
# 链最后一个可用版本（5.1.41 起该链被修掉）。
RUN curl -fsSL --retry 3 -o /app/lib/mysql-8.jar \
      "https://repo1.maven.org/maven2/mysql/mysql-connector-java/8.0.19/mysql-connector-java-8.0.19.jar" \
    || curl -fsSL --retry 3 -o /app/lib/mysql-8.jar \
      "https://maven.aliyun.com/repository/public/mysql/mysql-connector-java/8.0.19/mysql-connector-java-8.0.19.jar"
RUN curl -fsSL --retry 3 -o /app/lib/mysql-5.jar \
      "https://repo1.maven.org/maven2/mysql/mysql-connector-java/5.1.40/mysql-connector-java-5.1.40.jar" \
    || curl -fsSL --retry 3 -o /app/lib/mysql-5.jar \
      "https://maven.aliyun.com/repository/public/mysql/mysql-connector-java/5.1.40/mysql-connector-java-5.1.40.jar"
RUN curl -fsSL --retry 3 -o /app/lib/commons-collections-3.1.jar \
      "https://repo1.maven.org/maven2/commons-collections/commons-collections/3.1/commons-collections-3.1.jar" \
    || curl -fsSL --retry 3 -o /app/lib/commons-collections-3.1.jar \
      "https://maven.aliyun.com/repository/public/commons-collections/commons-collections/3.1/commons-collections-3.1.jar"

COPY VictimApp.java /app/VictimApp.java
COPY start.sh /app/start.sh
RUN chmod +x /app/start.sh \
 && javac -encoding UTF-8 -d /app/classes /app/VictimApp.java

EXPOSE 8080
CMD ["/app/start.sh"]
