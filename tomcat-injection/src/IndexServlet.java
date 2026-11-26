/*
 * SecLab · Tomcat 注入靶场 — 首页导航
 *
 * 一个纯 Servlet，列出五关入口。把它放在这里的作用只有一个：
 * 让人打开根路径时立刻知道每关的 URL 和它对应哪类注入，
 * 不用翻 README。所有漏洞点都在各自的 Servlet 里。
 *
 * 编译：javac --release 8 -cp <servlet-api.jar> -d <classes> *.java
 * 运行时 classpath 由 Tomcat 提供 servlet-api，不打包进 war。
 */

import java.io.IOException;
import java.io.PrintWriter;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class IndexServlet extends HttpServlet {

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp)
            throws ServletException, IOException {
        resp.setContentType("text/html; charset=UTF-8");
        PrintWriter out = resp.getWriter();
        out.println("<!doctype html><html><head><meta charset='utf-8'>");
        out.println("<title>SecLab · Tomcat 注入靶场</title>");
        out.println("<style>body{font-family:system-ui,sans-serif;max-width:900px;margin:40px auto;padding:0 20px;line-height:1.7}"
                + "code{background:#f2f2f2;padding:2px 6px;border-radius:4px}"
                + "li{margin:8px 0}.tag{color:#888;font-size:.9em}</style></head><body>");
        out.println("<h1>Tomcat 注入靶场</h1>");
        out.println("<p>五关，覆盖三类注入：Java SQLi、Tomcat 中间件、Java 组件。全部只绑 127.0.0.1。</p>");
        out.println("<ol>");
        out.println("<li><b>L1 · Java SQL 注入</b> <span class='tag'>Tomcat 8.5.19 + MySQL 8</span><br>"
                + "<code>GET /sqli?id=1</code> — 联合 / 报错 / 盲注，flag 在 <code>users</code> 表</li>");
        out.println("<li><b>L2 · PUT 写 webshell</b> <span class='tag'>CVE-2017-12615, Tomcat 8.5.19</span><br>"
                + "<code>PUT /shell.jsp/ HTTP/1.1</code> — readonly=false + 尾斜杠绕过</li>");
        out.println("<li><b>L3 · Ghostcat AJP 文件读取</b> <span class='tag'>CVE-2020-1938, AJP 8009</span><br>"
                + "通过 AJP 协议属性读 <code>WEB-INF/web.xml</code></li>");
        out.println("<li><b>L4 · Fastjson 反序列化</b> <span class='tag'>fastjson 1.2.24 + JNDI</span><br>"
                + "<code>POST /fastjson</code> — <code>@type</code> 触发 JdbcRowSetImpl 外带</li>");
        out.println("<li><b>L5 · SpEL 表达式注入</b> <span class='tag'>spring-expression 5.3.30</span><br>"
                + "<code>POST /spel</code> — <code>T(java.lang.Runtime)</code> 读 flag</li>");
        out.println("</ol>");
        out.println("<p>源码与练习说明见靶场目录 <code>README.md</code>。</p>");
        out.println("</body></html>");
    }
}
