import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

// =============================================================================
//  受害者应用：模拟一个「数据库配置测试」接口
//
//  真实场景里这类接口会让运维/用户填 JDBC URL，然后点「测试连接」。
//  只要 URL 可控，攻击者就能把连接指向自己的假 MySQL，并顺手打开
//  autoDeserialize —— 于是「测试连接」变成了「反序列化任意对象」。
//
//  三个 MODE 共用同一份代码，区别只在启动时的 classpath 和校验逻辑：
//    vuln8  → Connector/J 8.0.19，可被 ServerStatusDiffInterceptor 链打
//    vuln5  → Connector/J 5.1.40，可被 detectCustomCollations 链打
//    safe   → 同样 8.0.19，但拒绝危险参数（修复对照）
// =============================================================================
public class VictimApp implements HttpHandler {

    private static String mode = "vuln8";

    public static void main(String[] args) throws Exception {
        if (args.length > 0) {
            mode = args[0];
        }
        DriverManager.setLoginTimeout(8);
        HttpServer server = HttpServer.create(new InetSocketAddress("0.0.0.0", 8080), 0);
        server.createContext("/", new VictimApp());
        server.setExecutor(null);
        server.start();
        System.out.println("[*] VictimApp MODE=" + mode + " listening :8080");
    }

    @Override
    public void handle(HttpExchange ex) throws IOException {
        String path = ex.getRequestURI().getPath();
        Map<String, String> q = parseQuery(ex.getRequestURI().getRawQuery());

        if ("/connect".equals(path)) {
            handleConnect(ex, q);
        } else if ("/result".equals(path)) {
            handleResult(ex, q);
        } else {
            String theme;
            if ("vuln5".equals(mode)) {
                theme = "L2 排序规则投毒 — 5.x 的 SHOW COLLATION 链";
            } else if ("safe".equals(mode)) {
                theme = "L3 堵住入口 — 危险参数黑名单修复对照";
            } else {
                theme = "L1 拦截器劫持 — 8.x 的 SHOW SESSION STATUS 链";
            }
            String info = "MODE=" + mode + "\n"
                + "THEME=" + theme + "\n"
                + "GET /connect?url=<jdbc-url>&user=<user>&pass=<pass>  test DB connection\n"
                + "GET /result?name=l1.txt|l2.txt                      read pwned output\n";
            reply(ex, 200, info, "text/plain; charset=utf-8");
        }
    }

    // -------------------------------------------------------------------------
    // 漏洞点：JDBC URL 完全由请求参数决定，驱动按 URL 里的开关初始化。
    // safe 模式只做一个朴素的字符串黑名单，用来当「修复后」的对照组。
    // -------------------------------------------------------------------------
    private void handleConnect(HttpExchange ex, Map<String, String> q) throws IOException {
        String url = q.get("url");
        if (url == null || url.isEmpty()) {
            reply(ex, 400, "missing url", "text/plain; charset=utf-8");
            return;
        }

        String lower = url.toLowerCase(Locale.ROOT);
        if ("safe".equals(mode)) {
            String[] banned = {"autodeserialize", "queryinterceptors",
                               "statementinterceptors", "detectcustomcollations"};
            for (String b : banned) {
                if (lower.contains(b)) {
                    reply(ex, 403, "BLOCKED: dangerous JDBC property detected (" + b + ")",
                          "text/plain; charset=utf-8");
                    return;
                }
            }
        }

        String driver = "vuln5".equals(mode)
                ? "com.mysql.jdbc.Driver" : "com.mysql.cj.jdbc.Driver";
        String user = q.getOrDefault("user", "root");
        String pass = q.getOrDefault("pass", "root");

        try {
            Class.forName(driver);
            Connection conn = DriverManager.getConnection(url, user, pass);
            conn.close();
            reply(ex, 200, "CONNECTED", "text/plain; charset=utf-8");
        } catch (ClassNotFoundException e) {
            reply(ex, 200, "ERROR: driver missing - " + e.getMessage(), "text/plain; charset=utf-8");
        } catch (SQLException e) {
            String msg = String.valueOf(e.getMessage());
            if (msg.length() > 500) {
                msg = msg.substring(0, 500);
            }
            reply(ex, 200, "ERROR: " + msg, "text/plain; charset=utf-8");
        }
    }

    // -------------------------------------------------------------------------
    // gadget 把 flag 写进挂载出来的 /app/out，这里只是方便在浏览器/脚本里读回。
    // -------------------------------------------------------------------------
    private void handleResult(HttpExchange ex, Map<String, String> q) throws IOException {
        String name = q.get("name");
        if (!"l1.txt".equals(name) && !"l2.txt".equals(name)) {
            reply(ex, 400, "name must be l1.txt or l2.txt", "text/plain; charset=utf-8");
            return;
        }
        java.nio.file.Path p = Paths.get("/app/out", name);
        if (!Files.exists(p)) {
            reply(ex, 404, "NOT_PWNED", "text/plain; charset=utf-8");
            return;
        }
        String body = new String(Files.readAllBytes(p), StandardCharsets.UTF_8).trim();
        reply(ex, 200, body, "text/plain; charset=utf-8");
    }

    private static Map<String, String> parseQuery(String raw) throws IOException {
        Map<String, String> out = new HashMap<String, String>();
        if (raw == null || raw.isEmpty()) {
            return out;
        }
        for (String pair : raw.split("&")) {
            int i = pair.indexOf('=');
            String k = i < 0 ? pair : pair.substring(0, i);
            String v = i < 0 ? "" : pair.substring(i + 1);
            out.put(URLDecoder.decode(k, "UTF-8"), URLDecoder.decode(v, "UTF-8"));
        }
        return out;
    }

    private static void reply(HttpExchange ex, int code, String body, String type) throws IOException {
        byte[] data = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", type);
        ex.sendResponseHeaders(code, data.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(data);
        }
    }
}
