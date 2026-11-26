/*
 * SecLab · 帆软（FineReport）模板注入模拟靶场 —— 报表服务端
 * =============================================================================
 *
 * 这个程序模拟的是帆软报表引擎里最危险的一块：单元格表达式求值。
 *
 * 真实帆软的报表模板（.cpt / .frm）不是纯展示文件，它同时是一段"程序"：
 * 单元格里可以写 ${参数} 引用参数、写 SQL()/FILE() 之类的内置函数，
 * 报表引擎在渲染时用 com.fr.script.Calculator#evalValue 把表达式算出来。
 * 一旦用户可控的数据被拼进表达式源码，SSTI（服务端模板注入）就成立了。
 *
 * 本程序把这条链压缩成一个可本地复现的闭环：
 *
 *   请求 ?param=xxx
 *       ↓  直接字符串替换进模板的 ${param}        ← 漏洞根因
 *   单元格表达式 ${xxx}
 *       ↓  Nashorn ScriptEngine.eval()             ← 模拟 Calculator#evalValue
 *   内置函数 SQL() / FILE()  +  Java.type(...)     ← 帆软表达式引擎的"能力面"
 *       ↓  SQL("FRDemo", "VACUUM INTO ...")        ← 真实帆软链里写 webshell 的招式
 *   /app/webroot/shell.cpt                         ← 落地的"webshell"
 *       ↓  访问 /webroot/shell.cpt 再次渲染        ← 等价于 JSP 容器执行 shell
 *
 * 三个进程共用这份 class，用启动参数区分模式：
 *   19180 / vuln     无过滤，Nashorn 完全开放          L1 / L2 / L4
 *   19181 / filtered 天真黑名单（Runtime/exec/...）    L3 绕过
 *   19182 / patched  ClassFilter 白名单 + SQL 只读     L5 修复对照
 *
 * 说明：帆软是商业软件，没有公开 jar，所以用 JDK8 自带的 Nashorn 模拟它的
 * 表达式引擎。Nashorn 与帆软的 Calculator 在"能调 Java 类、能调函数"这一点上
 * 行为一致，因此绕过手法（字符串拼接、Java["type"]、反射）是相通的。
 * =============================================================================
 */

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import jdk.nashorn.api.scripting.ClassFilter;
import jdk.nashorn.api.scripting.NashornScriptEngineFactory;

import javax.script.ScriptEngine;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class Main {

    /* ===================== 路径与正则常量 ===================== */

    private static final String DB_PATH = "/app/data/FRDemo.db";
    private static final String WEBROOT = "/app/webroot";
    private static final String TEMPLATE_DIR = "/app/templates";

    /* webshell 标记：VACUUM INTO 写出的数据库文件是二进制，
       真实帆软里 JSP 引擎会跳过非脚本文本、只执行 <% %> 里的代码。
       这里用一对 HTML 注释模拟同样的"只取标记之间内容"语义。 */
    private static final Pattern SHELL_MARK = Pattern.compile(
            "<!--FR_SHELL_START-->(.*?)<!--FR_SHELL_END-->", Pattern.DOTALL);

    /* patched 模式：脚本只能通过 Java.type 访问这几个无害类。
       ClassFilter 拦的是脚本对 Java 类的显式访问，引擎内部照常工作，
       所以 7*7、字符串处理这些正常报表能力不受影响。 */
    private static final Set<String> ALLOWED_CLASSES = new HashSet<>(Arrays.asList(
            "java.lang.String",
            "java.lang.Math",
            "java.lang.Integer",
            "java.lang.Double",
            "java.lang.Boolean",
            "java.util.Arrays"
    ));

    /* filtered 模式的天真黑名单 —— 教学用的反面教材。
       挡连续的关键字，挡不住 JS 自己的字符串拼接、属性下标、Unicode 转义。 */
    private static final Pattern BLACKLIST = Pattern.compile(
            "(?i)Runtime|getRuntime|ProcessBuilder|Java\\s*\\.\\s*type|exec|Scanner|java\\s*\\.\\s*lang");

    public static void main(String[] args) throws Exception {
        final int port = Integer.parseInt(args[0]);
        final String mode = args[1];
        final String label = args[2];
        /* 三个 JVM 共用同一个 FRDemo.db。若各自 initDb 会抢 SQLite 文件锁，
           所以 start.sh 先用一个 port=0 的短命进程初始化，其余进程传 no-init。 */
        final boolean noInit = args.length > 3 && "no-init".equals(args[3]);

        if (!noInit) {
            initDb();
        }
        if (port == 0) {
            System.out.println("[init] FRDemo.db ready");
            return;
        }

        HttpServer server = HttpServer.create(new InetSocketAddress("0.0.0.0", port), 0);
        server.createContext("/", ex -> serve(ex, mode, label));
        server.setExecutor(Executors.newFixedThreadPool(8));
        server.start();
        System.out.println("[app] port=" + port + " mode=" + mode + " label=" + label);
    }

    /* ===================== HTTP 路由 ===================== */

    private static void serve(HttpExchange ex, String mode, String label) throws IOException {
        String path = ex.getRequestURI().getPath();
        Map<String, String> q = parseQuery(ex.getRequestURI().getRawQuery());

        String body;
        if (path.equals("/")) {
            body = "SecLab FineReport-SSTI simulator\n"
                    + "label=" + label + " mode=" + mode + "\n"
                    + "GET /report?name=sales&param=7*7   -> 渲染报表（触发点）\n"
                    + "GET /webroot/shell.cpt             -> 访问落地 shell\n"
                    + "GET /health                        -> 健康检查\n";
        } else if (path.equals("/health")) {
            body = "OK " + label + "\n";
        } else if (path.equals("/report")) {
            String name = q.getOrDefault("name", "sales");
            String param = q.getOrDefault("param", "1");
            body = renderReport(name, param, mode, label);
        } else if (path.startsWith("/webroot/")) {
            String file = path.substring("/webroot/".length());
            body = renderShell(file);
        } else {
            body = "404\n";
            send(ex, body, "text/plain; charset=utf-8", 404);
            return;
        }
        send(ex, body, "text/plain; charset=utf-8", 200);
    }

    private static void send(HttpExchange ex, String body, String type, int code) throws IOException {
        byte[] out = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", type);
        ex.sendResponseHeaders(code, out.length);
        ex.getResponseBody().write(out);
        ex.close();
    }

    /* ===================== 报表渲染（漏洞触发点） ===================== */

    /*
     * 这就是整靶场唯一的漏洞点，故意写得很直白：
     *
     *   模板内容是  "本期销售额：${param}"
     *   然后把字符串 "param" 原样替换成用户输入
     *
     * 于是 ?param=7*7 会拼出 ${7*7}，被表达式引擎算成 49。
     * 真实帆软里等价的场景是：报表参数被 Calculator.evalValue 当表达式求值，
     * 或者参数被拼进 SQL 数据集/标题表达式里再求值。
     *
     * 注意：用户输入里不要再带 ${}，模板已经提供了外层的大括号。
     */
    private static String renderReport(String name, String param, String mode, String label) {
        String tplFile = TEMPLATE_DIR + "/" + name.replaceAll("[^A-Za-z0-9_-]", "") + ".cpt";
        String tpl;
        try {
            tpl = new String(Files.readAllBytes(Paths.get(tplFile)), StandardCharsets.UTF_8);
        } catch (IOException e) {
            return "label=" + label + "\nerror=template not found: " + name + "\n";
        }

        String effective = param;
        if ("filtered".equals(mode)) {
            effective = BLACKLIST.matcher(param).replaceAll("");
        }

        String injected = tpl.replace("param", effective);
        String rendered = evalAll(injected, mode);

        return "label=" + label
                + "\nmode=" + mode
                + "\nname=" + name
                + "\nparam=" + effective
                + "\nrendered=" + rendered + "\n";
    }

    /*
     * 扫描模板里所有 ${...}，逐个交给表达式引擎求值。
     *
     * 不能用简单的正则：payload 里常带 JS 函数体、对象字面量，里面有成对的
     * 大括号。这里手动数括号深度，找到与 "${" 配对的那个 "}" 为止。
     * 字符串里的花括号理论上会干扰计数，但靶场 payload 用双引号且不含 {},
     * 所以够用；真要严谨得写词法分析器，那样反而偏离教学重点。
     */
    private static String evalAll(String text, String mode) {
        StringBuilder out = new StringBuilder();
        int i = 0;
        while (i < text.length()) {
            int start = text.indexOf("${", i);
            if (start < 0) {
                out.append(text, i, text.length());
                break;
            }
            out.append(text, i, start);

            int depth = 1;
            int j = start + 2;
            while (j < text.length() && depth > 0) {
                char ch = text.charAt(j);
                if (ch == '{') depth++;
                else if (ch == '}') depth--;
                if (depth > 0) j++;
            }
            if (depth != 0) {
                out.append(text, start, text.length());
                break;
            }
            out.append(eval(text.substring(start + 2, j), mode));
            i = j + 1;
        }
        return out.toString();
    }

    /* ===================== 表达式引擎 ===================== */

    /*
     * 建一个 Nashorn 引擎，并往里面注册帆软风格的内置函数。
     *
     *   FILE("/path")              读文件（模拟帆软的文件函数）
     *   SQL("FRDemo", "SELECT..")  执行数据连接上的 SQL
     *   ENV("NAME")                读环境变量
     *
     * 用 JS 包装函数而不是直接 put Java 对象，是为了让表达式里的调用语法
     * 看起来和帆软文档里的函数一致：SQL("conn", "sql")。
     */
    private static ScriptEngine createEngine(String mode) {
        NashornScriptEngineFactory factory = new NashornScriptEngineFactory();

        ScriptEngine engine;
        if ("patched".equals(mode)) {
            ClassFilter filter = className -> ALLOWED_CLASSES.contains(className);
            engine = factory.getScriptEngine(filter);
        } else {
            engine = factory.getScriptEngine();
        }

        engine.put("__fileBridge", new FileBridge(mode));
        engine.put("__sqlBridge", new SqlBridge(mode));
        try {
            engine.eval(
                    "function FILE(p){ return __fileBridge.read(p); }"
                            + "function ENV(n){ return __fileBridge.env(n); }"
                            + "function SQL(c,s){ return __sqlBridge.call(c,s); }"
            );
        } catch (Exception e) {
            throw new RuntimeException("register builtins failed", e);
        }
        return engine;
    }

    private static String eval(String expr, String mode) {
        try {
            Object r = createEngine(mode).eval(expr);
            return r == null ? "null" : String.valueOf(r);
        } catch (Exception e) {
            String msg = e.getMessage();
            if (msg == null) msg = e.getClass().getSimpleName();
            // 不吞异常：把错误类型回显出来，方便练习者判断 payload 卡在哪一步
            return "ERR:" + e.getClass().getSimpleName() + ": " + msg;
        }
    }

    /* ===================== 落地的 shell 渲染 ===================== */

    /*
     * 访问 /webroot/shell.cpt 时，从 VACUUM INTO 写出的数据库文件里抠出
     * 标记之间的表达式，再用"完全开放"的引擎求值。
     *
     * 为什么这里不受 mode 限制？因为这是已经落地的文件被容器执行，
     * 对应真实帆软里 JSP 文件被 Tomcat 执行 —— 请求参数过滤器管不到它。
     * 这也是"写文件 getshell"比"一次注入"危害更大的原因：它持久化了。
     */
    private static String renderShell(String file) {
        String safe = file.replaceAll("[^A-Za-z0-9_.-]", "");
        String full = WEBROOT + "/" + safe;
        try {
            byte[] raw = Files.readAllBytes(Paths.get(full));
            String text = new String(raw, StandardCharsets.ISO_8859_1);
            Matcher m = SHELL_MARK.matcher(text);
            if (!m.find()) {
                return "shell file exists but no marker found\n";
            }
            String expr = m.group(1).trim();
            return "[shell executed] " + eval(expr, "vuln") + "\n";
        } catch (IOException e) {
            return "no such shell file\n";
        }
    }

    /* ===================== 内置函数的 Java 桥 ===================== */

    public static class FileBridge {
        private final String mode;

        FileBridge(String mode) {
            this.mode = mode;
        }

        public String read(String path) {
            /* 修复关：把"读任意文件"这个能力本身关掉。
               只加 ClassFilter 不够 —— FILE() 是服务端注册进引擎的对象，
               不走 Java.type，光靠类白名单拦不住它。 */
            if ("patched".equals(mode)) {
                return "ERR: FILE() disabled in patched mode";
            }
            try {
                byte[] b = Files.readAllBytes(Paths.get(path));
                return new String(b, StandardCharsets.UTF_8).trim();
            } catch (IOException e) {
                return "ERR: " + e.getMessage();
            }
        }

        public String env(String name) {
            String v = System.getenv(name);
            return v == null ? "" : v;
        }
    }

    public static class SqlBridge {
        private final String mode;

        SqlBridge(String mode) {
            this.mode = mode;
        }

        /*
         * SQL(connection, statement)
         *
         * 只认帆软内置的 FRDemo 数据连接（一个真实 SQLite 库）。
         * SELECT 把第一列拼成字符串返回；其他语句执行后返回 OK。
         *
         * VACUUM INTO 是 SQLite 3.27+ 的特性：把整个数据库导出到指定文件。
         * 真实帆软漏洞里，攻击者先 INSERT 一行含 JSP 木马的数据，
         * 再 VACUUM INTO 到 webroot/shell.jsp —— 这里完全照搬这个思路。
         */
        public String call(String conn, String sql) {
            if (!"FRDemo".equals(conn)) {
                return "ERR: unknown connection " + conn;
            }
            String upper = sql.trim().toUpperCase();
            if ("patched".equals(mode) && !upper.startsWith("SELECT")) {
                return "ERR: SQL read-only in patched mode";
            }
            try (Connection c = DriverManager.getConnection("jdbc:sqlite:" + DB_PATH);
                 Statement st = c.createStatement()) {

                if (upper.startsWith("SELECT")) {
                    StringBuilder sb = new StringBuilder();
                    try (ResultSet rs = st.executeQuery(sql)) {
                        while (rs.next()) {
                            if (sb.length() > 0) sb.append("\n");
                            sb.append(rs.getString(1));
                        }
                    }
                    return sb.toString();
                } else {
                    st.execute(sql);
                    return "OK";
                }
            } catch (Exception e) {
                return "ERR: " + e.getMessage();
            }
        }
    }

    /* ===================== 数据库初始化 ===================== */

    /*
     * 每次启动都重建 FRDemo 库，保证靶场可重复练习：
     *   t_sales   —— 正常报表数据，让首页看起来像个真报表
     *   t_shell   —— 预置一行"无害模板"，L4 要把它改成恶意表达式再导出
     */
    private static void initDb() throws Exception {
        Class.forName("org.sqlite.JDBC");
        try (Connection c = DriverManager.getConnection("jdbc:sqlite:" + DB_PATH);
             Statement st = c.createStatement()) {

            st.execute("DROP TABLE IF EXISTS t_sales");
            st.execute("CREATE TABLE t_sales(region TEXT, amount INTEGER)");
            st.execute("INSERT INTO t_sales VALUES('华东', 1200)");
            st.execute("INSERT INTO t_sales VALUES('华南', 980)");
            st.execute("INSERT INTO t_sales VALUES('华北', 1500)");

            st.execute("DROP TABLE IF EXISTS t_shell");
            st.execute("CREATE TABLE t_shell(content TEXT)");
            st.execute("INSERT INTO t_shell VALUES('<!--FR_SHELL_START-->shell ready<!--FR_SHELL_END-->')");
        }
    }

    /* ===================== query string 解析 ===================== */

    private static Map<String, String> parseQuery(String raw) {
        Map<String, String> out = new HashMap<>();
        if (raw == null) return out;
        for (String pair : raw.split("&")) {
            int i = pair.indexOf('=');
            if (i < 0) continue;
            try {
                String k = URLDecoder.decode(pair.substring(0, i), "UTF-8");
                String v = URLDecoder.decode(pair.substring(i + 1), "UTF-8");
                out.put(k, v);
            } catch (Exception ignored) {
            }
        }
        return out;
    }
}
