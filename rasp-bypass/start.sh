#!/usr/bin/env bash
# =============================================================================
#  启动 8 个独立 JVM，每个 JVM = 一个关卡 = 一种 RASP 防护配置。
#
#  关键：rasp.hooks 决定「这一关 hook 了哪些危险方法」，
#        rasp.mode  决定「用什么上下文策略做判定」。
#  关卡越往后，hook 覆盖越广、上下文查得越严，需要用到的绕过手法也越底层。
# =============================================================================
set -u

AGENT=/opt/rasp/rasp-agent.jar
CP=/opt/rasp/app-classes
COMMON="-Djava.awt.headless=true"

# 公共 JVM 参数模板：rasp.agent.path 让 premain 能把自身塞进 bootstrap classpath
base() {
  local level="$1"
  echo "-javaagent:$AGENT \
        -Drasp.agent.path=$AGENT \
        -Drasp.level=$level \
        -Drasp.log=/tmp/rasp_l${level}.log"
}

# ---------- L1：只 hook Runtime.exec ----------
# 换 ProcessBuilder 就过。最基础的「等价 API 替换」。
java $(base 1) -Drasp.mode=blacklist -Drasp.hooks=RUNTIME_EXEC \
  -Dlab.level=1 -Dlab.port=8081 -cp "$CP" lab.app.LabServer &

# ---------- L2：hook 到 ProcessBuilder.start ----------
# 高层 API 全封，但底层 UNIXProcess 构造器没装探针 —— 反射绕过。
java $(base 2) -Drasp.mode=blacklist \
  -Drasp.hooks=RUNTIME_EXEC,PROCESSBUILDER_START \
  -Dlab.level=2 -Dlab.port=8082 -cp "$CP" lab.app.LabServer &

# ---------- L3：连 UNIXProcess 构造器也 hook ----------
# 但 forkAndExec 是 native 方法，没有字节码可插桩 —— Unsafe 绕过。
java $(base 3) -Drasp.mode=blacklist \
  -Drasp.hooks=RUNTIME_EXEC,PROCESSBUILDER_START,UNIXPROCESS_INIT,PROCESSIMPL_INIT \
  -Dlab.level=3 -Dlab.port=8083 -cp "$CP" lab.app.LabServer &

# ---------- L4：所有 exec hook 都开，但只查请求线程 ----------
# 子线程没有 markRequest 标记 —— 线程切换绕过。
java $(base 4) -Drasp.mode=request-thread \
  -Drasp.hooks=RUNTIME_EXEC,PROCESSBUILDER_START,UNIXPROCESS_INIT,PROCESSIMPL_INIT \
  -Dlab.level=4 -Dlab.port=8084 -cp "$CP" lab.app.LabServer &

# ---------- L5：全线程查，但加入调用者包检查 ----------
# 只信 lab.app.* 发起的调用 —— Nashorn 脚本引擎绕过。
java $(base 5) -Drasp.mode=caller-check \
  -Drasp.hooks=RUNTIME_EXEC,PROCESSBUILDER_START,UNIXPROCESS_INIT,PROCESSIMPL_INIT \
  -Dlab.level=5 -Dlab.port=8085 -cp "$CP" lab.app.LabServer &

# ---------- L6：文件读取 sink：只 hook FileInputStream ----------
java $(base 6) -Drasp.mode=blacklist -Drasp.hooks=FILEINPUTSTREAM_INIT \
  -Dlab.level=6 -Dlab.port=8086 -cp "$CP" lab.app.LabServer &

# ---------- L7：Java 层全 hook + 调用栈检查 ----------
# 但 JNI 在 C 层执行，Java 探针全程失明 —— native 绕过。
java $(base 7) -Drasp.mode=caller-check \
  -Drasp.hooks=RUNTIME_EXEC,PROCESSBUILDER_START,UNIXPROCESS_INIT,PROCESSIMPL_INIT \
  -Dlab.level=7 -Dlab.port=8087 -cp "$CP" lab.app.LabServer &

# ---------- L8：全 hook，但 RASP 自己开了无鉴权管理端口 9998 ----------
# 应用有 SSRF —— 先关 RASP 再执行。
java $(base 8) -Drasp.mode=blacklist \
  -Drasp.hooks=RUNTIME_EXEC,PROCESSBUILDER_START,UNIXPROCESS_INIT,PROCESSIMPL_INIT \
  -Drasp.admin.port=9998 \
  -Dlab.level=8 -Dlab.port=8088 -cp "$CP" lab.app.LabServer &

echo "[rasp-lab] 8 levels started: 8081-8088, admin 9998"
wait
