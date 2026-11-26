import com.sun.management.HotSpotDiagnosticMXBean;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;

import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.lang.management.ManagementFactory;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Spring Boot Actuator /heapdump 未授权访问靶场（纯 JDK 实现，不依赖 Spring）。
 *
 * 要点：
 *  1) 用 com.sun.management.HotSpotDiagnosticMXBean.dumpHeap() 现场生成真实 HPROF
 *     二进制堆转储，不是伪造文本——dump 出来的东西能拿 MAT / jhat / strings 真刀真枪分析。
 *  2) 敏感数据（flag、数据库密码、JWT 密钥、云凭证）全部塞进 static 字段或实例对象，
 *     这些对象一定活在 Java 堆里，因此一定出现在 HPROF 的字符串记录中。
 *  3) 三种 mode 模拟现实中的三种配置：
 *       vuln    — actuator 全开，/actuator/heapdump 直接下载，env 里 flag 明文
 *       hidden  — 基础路径改成 /manage，env 密码打码，只能靠 heapdump 挖
 *       patched — 只留 health，heapdump 端点一律 404（修复对照）
 *
 * 用法：java HeapdumpApp <port> <mode> <flagDir>
 */
public class HeapdumpApp {

    /* ===== 容器内由 flags 卷挂进来的 flag 文件，static 强引用保证进堆 ===== */
    static String FLAG_L1;   // actuator 枚举即得
    static String FLAG_L2;   // 从 heapdump 挖数据库密码
    static String FLAG_L3;   // 从 heapdump 挖 JWT 密钥
    static String FLAG_L4;   // 从 heapdump 挖环境变量里的云凭证

    /* ===== 模拟真实业务里散落在堆各处的敏感对象 ===== */
    static final Map<String, String> APP_CONFIG = new LinkedHashMap<>();
    static AppInstance PROD_SESSION;          // 实例字段里的 token
    static CloudCredentials CLOUD_CRED;      // 环境变量读来的凭证

    static String MODE;
    static String BASE;                      // actuator 基础路径：/actuator 或 /manage

    public static void main(String[] args) throws Exception {
        int port = Integer.parseInt(args[0]);
        MODE = args[1];
        String flagDir = args[2];

        FLAG_L1 = readTrim(flagDir + "/l1.flag");
        FLAG_L2 = readTrim(flagDir + "/l2.flag");
        FLAG_L3 = readTrim(flagDir + "/l3.flag");
        FLAG_L4 = readTrim(flagDir + "/l4.flag");

        // 模拟 application.properties 里的敏感项：vuln 明文，hidden/patched 打码
        APP_CONFIG.put("spring.datasource.url", "jdbc:mysql://10.0.8.21:3306/prod?useSSL=false");
        APP_CONFIG.put("spring.datasource.username", "prod_ro");
        APP_CONFIG.put("spring.datasource.password",
                MODE.equals("vuln") ? "Db!2026#" + FLAG_L2 : "******");
        APP_CONFIG.put("app.jwt.secret", "HS512-" + FLAG_L3 + "-end");
        APP_CONFIG.put("management.endpoints.web.exposure.include", "*");

        PROD_SESSION = new AppInstance("admin", FLAG_L4 + ":session-token");
        CLOUD_CRED = new CloudCredentials(
                System.getenv().getOrDefault("CLOUD_ACCESS_KEY", "AKIAFAKEACCESSKEY"),
                System.getenv().getOrDefault("CLOUD_SECRET_KEY", "sk_live_" + FLAG_L4));

        BASE = MODE.equals("hidden") ? "/manage" : "/actuator";

        HttpServer server = HttpServer.create(new InetSocketAddress("0.0.0.0", port), 0);
        server.createContext("/", new Router());
        server.setExecutor(null);
        server.start();
        System.out.println("[+] HeapdumpApp mode=" + MODE + " base=" + BASE + " listening " + port);
    }

    /** 按路径分发，模拟 Actuator 端点行为 */
    static class Router implements HttpHandler {
        public void handle(HttpExchange ex) throws IOException {
            String path = ex.getRequestURI().getPath();
            try {
                if (path.equals("/")) {
                    send(ex, 200, "text/plain",
                            "Actuator Demo (" + MODE + ")\nTry " + BASE + "\n");
                } else if (path.equals(BASE) || path.equals(BASE + "/")) {
                    if (MODE.equals("patched")) {
                        sendJson(ex, 404, "{\"timestamp\":\"" + now() + "\",\"status\":404,\"error\":\"Not Found\",\"path\":\"" + path + "\"}");
                    } else {
                        sendJson(ex, 200, linksJson());
                    }
                } else if (path.equals(BASE + "/health")) {
                    sendJson(ex, 200, "{\"status\":\"UP\"}");
                } else if (path.equals(BASE + "/env")) {
                    if (MODE.equals("patched")) {
                        sendJson(ex, 404, "{\"status\":404,\"error\":\"Not Found\"}");
                    } else {
                        sendJson(ex, 200, envJson());
                    }
                } else if (path.equals(BASE + "/heapdump")) {
                    if (MODE.equals("patched")) {
                        sendJson(ex, 404, "{\"status\":404,\"error\":\"Not Found\"}");
                    } else {
                        dumpHeapResponse(ex);
                    }
                } else {
                    sendJson(ex, 404, "{\"timestamp\":\"" + now() + "\",\"status\":404,\"error\":\"Not Found\",\"path\":\"" + path + "\"}");
                }
            } catch (Throwable t) {
                sendJson(ex, 500, "{\"status\":500,\"error\":\"" + t + "\"}");
            }
        }
    }

    /** /actuator 端点索引，真实环境就是这么把 heapdump 端点暴露出来的 */
    static String linksJson() {
        StringBuilder b = new StringBuilder("{\"_links\":{");
        b.append("\"self\":{\"href\":\"" + BASE + "\"},");
        b.append("\"health\":{\"href\":\"" + BASE + "/health\"},");
        b.append("\"env\":{\"href\":\"" + BASE + "/env\"},");
        b.append("\"heapdump\":{\"href\":\"" + BASE + "/heapdump\",\"templated\":false}");
        b.append("}}");
        return b.toString();
    }

    /** /actuator/env：vuln 模式把 L1 flag 当普通配置项明文吐出来 */
    static String envJson() {
        StringBuilder b = new StringBuilder("{\"activeProfiles\":[],\"propertySources\":[{");
        b.append("\"name\":\"applicationConfig: [classpath:/application.properties]\",");
        b.append("\"properties\":{");
        boolean first = true;
        for (Map.Entry<String, String> e : APP_CONFIG.entrySet()) {
            if (!first) b.append(",");
            first = false;
            b.append("\"" + e.getKey() + "\":{\"value\":\"" + esc(e.getValue()) + "\",\"origin\":\"application.properties\"}");
        }
        if (MODE.equals("vuln")) {
            b.append(",\"app.flag.actuator\":{\"value\":\"" + FLAG_L1 + "\",\"origin\":\"application.properties\"}");
        }
        b.append("}}]}");
        return b.toString();
    }

    /** 现场 dump 整个 JVM 堆，把 HPROF 字节流直接作为 HTTP 响应体返回 */
    static void dumpHeapResponse(HttpExchange ex) throws Exception {
        File f = File.createTempFile("heapdump-", ".hprof");
        // dumpHeap 要求目标路径不存在，createTempFile 会先建文件，这里必须先删掉
        f.delete();
        HotSpotDiagnosticMXBean mxBean = ManagementFactory.newPlatformMXBeanProxy(
                ManagementFactory.getPlatformMBeanServer(),
                "com.sun.management:type=HotSpotDiagnostic",
                HotSpotDiagnosticMXBean.class);
        mxBean.dumpHeap(f.getAbsolutePath(), true); // live=true 只保留可达对象，flag 是 static 引用必然可达
        byte[] body = Files.readAllBytes(f.toPath());
        ex.getResponseHeaders().set("Content-Type", "application/octet-stream");
        ex.getResponseHeaders().set("Content-Disposition", "attachment; filename=heapdump.hprof");
        ex.sendResponseHeaders(200, body.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(body);
        }
        f.delete();
        System.out.println("[+] heapdump served: " + body.length + " bytes");
    }

    static String readTrim(String p) throws IOException {
        return new String(Files.readAllBytes(new File(p).toPath()), StandardCharsets.UTF_8).trim();
    }

    static String esc(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n");
    }

    static String now() {
        return new java.text.SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'").format(new java.util.Date());
    }

    static void send(HttpExchange ex, int code, String type, String body) throws IOException {
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", type);
        ex.sendResponseHeaders(code, b.length);
        try (OutputStream os = ex.getResponseBody()) { os.write(b); }
    }

    static void sendJson(HttpExchange ex, int code, String json) throws IOException {
        send(ex, code, "application/vnd.spring-boot.actuator.v3+json", json);
    }

    /** 模拟会话对象：token 藏在实例字段里，堆转储同样能挖出来 */
    static class AppInstance {
        String username;
        String sessionToken;
        AppInstance(String u, String t) { username = u; sessionToken = t; }
    }

    /** 模拟从环境变量加载的云凭证对象 */
    static class CloudCredentials {
        String accessKey;
        String secretKey;
        CloudCredentials(String a, String s) { accessKey = a; secretKey = s; }
    }
}
