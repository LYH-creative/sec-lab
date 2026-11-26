/*
 * SecLab · Tomcat 注入靶场 — L1 Java SQL 注入
 *
 * 漏洞成因就一行：把请求参数用字符串拼进 SQL。
 * 这里刻意保留三种典型场景，方便对照：
 *   - 数字型：  WHERE id = ' + id    （无需闭合引号）
 *   - 字符型：  WHERE name = '${name}'（要闭合单引号 + 注释）
 *   - 报错回显：把 SQLException 的 message 直接写回响应
 *
 * 用 PreparedStatement 的写法在源码末尾的注释里给出，做修复对照。
 * 数据库里有一张 users 表，flag 藏在一列里。
 */

import java.io.IOException;
import java.io.PrintWriter;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.Statement;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class SqliServlet extends HttpServlet {

    private static final String JDBC = "jdbc:mysql://db:3306/injection"
            + "?useUnicode=true&characterEncoding=utf8"
            + "&allowMultiQueries=true&serverTimezone=UTC"
            + "&useSSL=false&allowPublicKeyRetrieval=true";

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp)
            throws ServletException, IOException {
        resp.setContentType("text/html; charset=UTF-8");
        PrintWriter out = resp.getWriter();

        String id = req.getParameter("id");
        String name = req.getParameter("name");
        String mode = req.getParameter("mode"); // union | error | blind

        if (id == null && name == null) {
            out.println("<h2>L1 · Java SQL 注入</h2>");
            out.println("<p>参数：<code>?id=1</code>（数字型）或 <code>?name=admin</code>（字符型）</p>");
            out.println("<p>模式：<code>&mode=union|error|blind</code>（默认 union）</p>");
            out.println("<p>试试 <code>?id=1%27%20union%20select%201,2,3,database()--+</code></p>");
            return;
        }

        // 是否把异常信息回显：mode=error 时回显，其他模式吞掉
        boolean showError = "error".equals(mode);

        // 选择拼接方式
        String sql;
        if (id != null) {
            sql = "SELECT id, username, password, secret FROM users WHERE id = " + id;
        } else {
            sql = "SELECT id, username, password, secret FROM users WHERE name = '" + name + "'";
        }

        out.println("<pre>SQL: " + esc(sql) + "</pre>");

        try {
            Class.forName("com.mysql.cj.jdbc.Driver");
            try (Connection conn = DriverManager.getConnection(JDBC, "lab", "lab123");
                 Statement stmt = conn.createStatement();
                 ResultSet rs = stmt.executeQuery(sql)) {

                ResultSetMetaData md = rs.getMetaData();
                int cols = md.getColumnCount();
                out.println("<table border='1' cellpadding='6'><tr>");
                for (int i = 1; i <= cols; i++) {
                    out.println("<th>" + esc(md.getColumnName(i)) + "</th>");
                }
                out.println("</tr>");
                int rows = 0;
                while (rs.next()) {
                    rows++;
                    out.println("<tr>");
                    for (int i = 1; i <= cols; i++) {
                        out.println("<td>" + esc(String.valueOf(rs.getObject(i))) + "</td>");
                    }
                    out.println("</tr>");
                }
                out.println("</table>");
                out.println("<p>rows=" + rows + "</p>");

                // blind 模式只给布尔信号，不给数据，逼着用布尔盲注逐字符猜
                if ("blind".equals(mode)) {
                    out.println("<p>BLIND_RESULT=" + (rows > 0 ? "TRUE" : "FALSE") + "</p>");
                }
            }
        } catch (Exception e) {
            if (showError) {
                out.println("<pre style='color:red'>ERROR: " + esc(e.getMessage()) + "</pre>");
            } else {
                out.println("<pre>查询出错（已关闭回显，试试 mode=error）</pre>");
            }
        }
    }

    private static String esc(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }

    /*
     * 修复对照（正确写法）：
     *
     *   String sql = "SELECT id, username, password, secret FROM users WHERE id = ?";
     *   try (PreparedStatement ps = conn.prepareStatement(sql)) {
     *       ps.setInt(1, Integer.parseInt(id));   // 参数与 SQL 文本分离
     *       try (ResultSet rs = ps.executeQuery()) { ... }
     *   }
     *
     * PreparedStatement 的 ? 是占位符，参数值在 SQL 编译之后才绑定，
     * 永远不会被当成 SQL 语法解析。这才是根治，不是"过滤关键字"。
     */
}
