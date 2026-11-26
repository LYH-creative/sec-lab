# =============================================================================
#  Tomcat 注入靶场 · Web 容器（Tomcat 8.5.19 on JDK 8）
# =============================================================================
#
#  为什么钉 8.5.19：
#    - CVE-2017-12615（PUT 写 shell）影响 7.0.0~7.0.81 / 8.0.0~8.0.46 / 8.5.0~8.5.19
#    - CVE-2020-1938（Ghostcat AJP）影响 8.5.x < 8.5.51
#    8.5.19 同时命中这两个中间件洞，一个版本就能练两个 CVE。
#
#  运行镜像用 eclipse-temurin:8-jre —— Servlet 全部预编译成 major 52，
#  不需要 JSP 运行时编译，所以 JRE 足够，镜像更小。
#
#  L2 的配置：把 conf/web.xml 里 DefaultServlet 的 readonly 改成 false。
#  L3 的配置：server.xml 里保留 AJP Connector（8.5.19 默认就有，端口 8009）。
#  L4 的配置：JVM 加 -Dcom.sun.jndi.ldap.object.trustURLCodebase=true，
#             还原 JDK 8u191 之前"JNDI 能加载远程 codebase"的历史环境。
# =============================================================================

FROM eclipse-temurin:8-jre

ENV CATALINA_HOME=/opt/tomcat
WORKDIR /opt

#  Tomcat 本体 + 依赖 jar + 编译好的 class
COPY deps/apache-tomcat-8.5.19.tar.gz /tmp/tomcat.tgz
RUN tar xzf /tmp/tomcat.tgz -C /opt \
 && mv /opt/apache-tomcat-8.5.19 /opt/tomcat \
 && rm /tmp/tomcat.tgz

COPY deps/mysql-connector-j-8.0.33.jar  /opt/tomcat/webapps/ROOT/WEB-INF/lib/
COPY deps/fastjson-1.2.24.jar           /opt/tomcat/webapps/ROOT/WEB-INF/lib/
COPY deps/spring-expression-5.3.30.jar  /opt/tomcat/webapps/ROOT/WEB-INF/lib/
COPY deps/spring-core-5.3.30.jar        /opt/tomcat/webapps/ROOT/WEB-INF/lib/
COPY deps/spring-jcl-5.3.30.jar         /opt/tomcat/webapps/ROOT/WEB-INF/lib/
COPY tomcat/webapps/ROOT/               /opt/tomcat/webapps/ROOT/
COPY tomcat/conf/web.xml                /opt/tomcat/conf/web.xml

# 删掉 Tomcat 原生 index.jsp，换成我们的跳转页。
# 注意：不能把 IndexServlet 映射到 "/" —— 那会顶替 DefaultServlet，
# 导致 L2 的 PUT 请求走不到 DefaultServlet 而返回 405。
# 所以首页走 index.html → /home，DefaultServlet 保持占据 "/"。
RUN rm -f /opt/tomcat/webapps/ROOT/index.jsp \
 && sed -i 's#<welcome-file>index.jsp</welcome-file>#<welcome-file>index.html</welcome-file>#' /opt/tomcat/conf/web.xml

# L2：readonly=false 已写进 tomcat/conf/web.xml（见该文件注释），
# 这里只做一次校验，确保配置真的进镜像了。
RUN grep -A1 'param-name>readonly' /opt/tomcat/conf/web.xml

# flag 由 compose 挂载到 /flag_l1（SQLi 脚本读）和 /flag_l4（恶意类读）
# L3 的 flag 在 web.xml 的 description 里

ENV CATALINA_OPTS="-Dcom.sun.jndi.ldap.object.trustURLCodebase=true -Djava.net.preferIPv4Stack=true"

EXPOSE 8080 8009

CMD ["/opt/tomcat/bin/catalina.sh", "run"]
