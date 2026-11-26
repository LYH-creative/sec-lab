# =============================================================================
#  RASP 绕过靶场
# =============================================================================
#  构建阶段做的事：
#    1. 从 Maven Central 拉 ASM 9.6（asm + asm-commons），字节码插桩要用。
#    2. 编译 RASP Agent（RaspAgent/RaspTransformer/RaspGuard），打成带 Premain-Class
#       的 jar，并保持 agent 包结构，方便 appendToBootstrapClassLoaderSearch。
#    3. 编译 Web 应用 LabServer.java（classpath 里要带上 agent jar，因为应用要
#       引用 lab.rasp.RaspGuard.markRequest()/statusJson()）。
#    4. 用 gcc 把 NativeExec.c 编成 libnativeexec.so（L7 用）。
#
#  为什么钉在 JDK 8：
#    8u504 里 java.lang.UNIXProcess 还在（JDK9+ 合并进 ProcessImpl 且内部签名变了），
#    L2/L3 的反射 payload 依赖它的构造器签名。而且 JDK8 对反射私有成员的限制最少，
#    不用加一堆 --add-opens。这也是真实 RASP 攻防最常见的实验版本。
# =============================================================================

FROM eclipse-temurin:8-jdk AS build

# JNI 编译要 gcc + JNI 头文件（JDK 里自带 jni.h，但 include 路径要显式给）
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends gcc libc6-dev \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /build

# ASM：拉不到官方就退阿里云镜像（国内网络常见情况）
RUN set -eu; \
    for a in asm asm-commons; do \
      f="/build/lib-$a.jar"; \
      curl -fsSL --retry 3 -o "$f" \
        "https://repo1.maven.org/maven2/org/ow2/asm/$a/9.6/$a-9.6.jar" \
      || curl -fsSL --retry 3 -o "$f" \
        "https://maven.aliyun.com/repository/public/org/ow2/asm/$a/9.6/$a-9.6.jar"; \
    done; \
    ls -lh /build/lib-*.jar

COPY agent/src /build/agent/src
COPY app/src /build/app/src
COPY native/NativeExec.c /build/native/NativeExec.c

# ---- 编译 Agent ----
RUN mkdir -p /build/agent-classes /build/agent-jar \
 && javac -encoding UTF-8 -cp "/build/lib-asm.jar:/build/lib-asm-commons.jar" \
      -d /build/agent-classes \
      /build/agent/src/lab/rasp/RaspGuard.java \
      /build/agent/src/lab/rasp/RaspTransformer.java \
      /build/agent/src/lab/rasp/RaspAgent.java \
 && cp -r /build/agent-classes/lab /build/agent-jar/ \
 # 把 ASM 的依赖类也打进 agent jar：transformer 在 system classloader 跑，需要 ASM
 && cd /build/agent-jar \
 && jar xf /build/lib-asm.jar org/objectweb/asm \
 && jar xf /build/lib-asm-commons.jar org/objectweb/asm/commons \
 && printf 'Premain-Class: lab.rasp.RaspAgent\nCan-Retransform-Classes: true\nCan-Redefine-Classes: true\n' > /build/manifest.mf \
 && jar cfm /build/rasp-agent.jar /build/manifest.mf -C /build/agent-jar . \
 && ls -lh /build/rasp-agent.jar

# ---- 编译 Web 应用 ----
RUN mkdir -p /build/app-classes \
 && javac -encoding UTF-8 -cp /build/rasp-agent.jar \
      -d /build/app-classes /build/app/src/lab/app/LabServer.java \
 && ls -lh /build/app-classes/lab/app/

# ---- 编译 JNI so ----
RUN mkdir -p /opt/rasp/lib \
 && gcc -shared -fPIC -Wall \
      -I"$JAVA_HOME/include" -I"$JAVA_HOME/include/linux" \
      -o /opt/rasp/lib/libnativeexec.so /build/native/NativeExec.c \
 && ls -lh /opt/rasp/lib/

# =============================================================================
#  运行阶段
# =============================================================================
FROM eclipse-temurin:8-jdk

WORKDIR /opt/rasp
COPY --from=build /build/rasp-agent.jar /opt/rasp/rasp-agent.jar
COPY --from=build /build/app-classes /opt/rasp/app-classes
COPY --from=build /opt/rasp/lib/libnativeexec.so /opt/rasp/lib/libnativeexec.so
COPY start.sh /opt/rasp/start.sh
RUN chmod +x /opt/rasp/start.sh

# 8 个关卡端口 + L8 的 RASP 管理端口 9998
EXPOSE 8081 8082 8083 8084 8085 8086 8087 8088 9998

CMD ["/opt/rasp/start.sh"]
