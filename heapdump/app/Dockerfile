# =============================================================================
#  Actuator /heapdump 靶场镜像
# =============================================================================
#  纯 JDK 实现，不拉 Spring 依赖：HotSpotDiagnosticMXBean 是 JDK 自带 MBean，
#  Java 8 起就有，本地已有 eclipse-temurin:8-jdk，省一次镜像拉取。
#  HPROF 里的 UTF8 字符串是 modified-UTF8 字节流，跟 Java 内部 String 表示无关，
#  所以 strings 工具能直接搜到 flag。
# =============================================================================

FROM eclipse-temurin:8-jdk

RUN mkdir -p /app/classes /app/flags
COPY HeapdumpApp.java /app/HeapdumpApp.java
COPY start.sh /app/start.sh

RUN chmod +x /app/start.sh; \
    javac -encoding UTF-8 -d /app/classes /app/HeapdumpApp.java

EXPOSE 8080 8081 8082
CMD ["/app/start.sh"]
