/*
 * FreeMarker SSTI 练习靶场 · 服务端全部逻辑
 *
 * ============================================================================
 * 漏洞模型
 * ============================================================================
 *
 *   请求 /render?name=guest&template=<用户输入>
 *       ↓
 *   Java 字符串拼接：把输入直接塞进 FTL 模板源码
 *       ↓
 *   new Template(...).process(...)                ← 漏洞点：输入成为模板代码
 *       ↓
 *   FreeMarker 解析指令、求值 ${...} 插值
 *       ↓
 *   ?new 实例化 freemarker.template.utility.Execute → 命令执行
 *
 * 这不是模拟表达式引擎，而是真的跑 FreeMarker 2.3.32。
 * 之所以用字符串拼接输入而非 FreeMarker 变量插值，是因为真实 SSTI 的本质
 * 就是「用户可控数据进入了模板源码」——如果只作为 ${name} 的数据传入，
 * FreeMarker 只会当普通字符串输出，不会执行。
 *
 * ============================================================================
 * 三种 mode 的能力面（危害上限由这里决定，不是由过滤字符决定）
 * ============================================================================
 *
 *   vuln      UNRESTRICTED_RESOLVER + ?api 开启  → ?new 可实例化任意类
 *   filtered  同 vuln，但输入先过关键字黑名单     → L3 练字符串拼接绕过
 *   patched   ALLOWS_NOTHING_RESOLVER + ?api 关闭 → ?new 一律拒绝
 *
 * 三个 JVM 各跑一个 mode，共用同一份 Main.class。
 */

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import freemarker.template.Configuration;
import freemarker.template.Template;
import freemarker.template.TemplateException;
import freemarker.template.TemplateExceptionHandler;
import freemarker.core.TemplateClassResolver;

import java.io.IOException;
import java.io.StringReader;
import java.io.StringWriter;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.regex.Pattern;

public class Main {

    private static final String WEBROOT = "/app/webroot";

    /*
     * filtered 模式的黑名单：删掉这些连续字样。
     * 注意它删的是「字符层面」的连续字符串，而 FTL 是真正的模板语言，
     * 类名可以用字符串拼接构造，所以绕过是必然的（L3）。
     */
    /*
     * 故意不把 ?new 放进黑名单：它是 FTL 语法，删了会让 payload 从语法层
     * 直接失效，而不是教到「字符串拼接绕过」这个点。黑名单只删类名和
     * 命令关键字——这些都能用 FTL 的字符串相加拼回来。
     */
    private static final Pattern BLACKLIST = Pattern.compile(
            "Execute|Runtime|ProcessBuilder|freemarker\\.template\\.utility|java\\.lang|cat|/flag"
    );

    public static void main(String[] args) throws Exception {
        int port = Integer.parseInt(args[0]);
        String mode = args[1];
        String label = args[2];

        if (port == 0) {
            System.out.println("[init] nothing to initialize, freemarker is pure java");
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
            body = "SecLab FreeMarker-SSTI simulator\n"
                    + "label=" + label + " mode=" + mode + "\n"
                    + "GET /render?name=guest&template=${7*7}   -> 渲染模板（触发点）\n"
                    + "GET /webroot/shell.ftl                  -> 访问落地 shell\n"
                    + "GET /health                             -> 健康检查\n";
        } else if (path.equals("/health")) {
            body = "OK " + label + "\n";
        } else if (path.equals("/render")) {
            String name = q.getOrDefault("name", "guest");
            String tplInput = q.getOrDefault("template", "1");
            body = render(tplInput, name, mode, label);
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

    /* ===================== FreeMarker 配置（能力面） ===================== */

    /*
     * 每个请求新建一个 Configuration，避免三个 mode 之间的状态互相污染。
     * 真正的差异只有两行：newBuiltinClassResolver 和 ?api 开关。
     *
     * vuln/filtered：UNRESTRICTED_RESOLVER 让 ?new 能实例化任意 Java 类，
     *   freemarker.template.utility.Execute 实现了 TemplateMethodModelEx，
     *   于是 ?new() 拿到它、再像函数一样调用即可执行命令。
     * patched：ALLOWS_NOTHING_RESOLVER 让 ?new 构造任何类都抛异常；
     *   同时关掉 ?api，堵住从已有对象反向拿 Java 类的路。
     */
    private static Configuration createConfig(String mode) {
        Configuration cfg = new Configuration(Configuration.VERSION_2_3_32);
        cfg.setDefaultEncoding("UTF-8");
        cfg.setTemplateExceptionHandler(TemplateExceptionHandler.RETHROW_HANDLER);
        cfg.setLogTemplateExceptions(false);
        cfg.setWrapUncheckedExceptions(true);

        if ("patched".equals(mode)) {
            cfg.setNewBuiltinClassResolver(TemplateClassResolver.ALLOWS_NOTHING_RESOLVER);
            cfg.setAPIBuiltinEnabled(false);
        } else {
            cfg.setNewBuiltinClassResolver(TemplateClassResolver.UNRESTRICTED_RESOLVER);
            cfg.setAPIBuiltinEnabled(true);
        }
        return cfg;
    }

    /* ===================== 漏洞触发点 ===================== */

    /*
     * 唯一的漏洞点，故意写得很直白：
     *
     *   String tpl = "Hello " + userInput + "!";
     *
     * 用户输入的 template 参数直接成为 FTL 源码的一部分。
     * 传 ${7*7}  →  Hello 49!
     * 传 <#assign ex="...Execute"?new()>${ex("id")}  →  命令被真的执行。
     *
     * filtered 模式在拼接之前删黑名单字符，仅此而已——它不改能力面，
     * 所以字符串拼接构造出同样的类名就能绕过（见 L3）。
     */
    private static String render(String tplInput, String name, String mode, String label) {
        String effective = tplInput;
        if ("filtered".equals(mode)) {
            effective = BLACKLIST.matcher(tplInput).replaceAll("");
        }

        String tpl = "Hello " + name + ", " + effective + "!";
        String rendered;
        try {
            rendered = evalTemplate(tpl, mode);
        } catch (Exception e) {
            rendered = "ERR:" + e.getClass().getSimpleName() + ": " + oneLine(e.getMessage());
        }

        return "label=" + label
                + "\nmode=" + mode
                + "\nname=" + name
                + "\ntemplate=" + effective
                + "\nrendered=" + rendered + "\n";
    }

    private static String evalTemplate(String tpl, String mode) throws IOException, TemplateException {
        Configuration cfg = createConfig(mode);
        Template template = new Template("dynamic", new StringReader(tpl), cfg);
        Map<String, Object> data = new HashMap<>();
        data.put("name", "guest");
        StringWriter out = new StringWriter();
        template.process(data, out);
        return out.toString();
    }

    /* ===================== 落地 shell 渲染 ===================== */

    /*
     * 访问 /webroot/shell.ftl 时，从磁盘读文件、当作模板再渲染一次。
     * 等价于 JSP 容器执行 webshell：文件一旦落地，就能反复触发，
     * 请求参数过滤根本管不到这里——这就是 L4 比 L2 危害更大的原因。
     */
    private static String renderShell(String file) {
        if (!file.endsWith(".ftl") || file.contains("/") || file.contains("..")) {
            return "404\n";
        }
        String full = WEBROOT + "/" + file;
        String tpl;
        try {
            tpl = new String(Files.readAllBytes(Paths.get(full)), StandardCharsets.UTF_8);
        } catch (IOException e) {
            return "404 shell not found\n";
        }
        String rendered;
        try {
            rendered = evalTemplate(tpl, "vuln");
        } catch (Exception e) {
            rendered = "ERR:" + e.getClass().getSimpleName() + ": " + oneLine(e.getMessage());
        }
        return "[shell rendered] " + rendered.trim() + "\n";
    }

    private static String oneLine(String s) {
        if (s == null) return "";
        return s.replace("\n", " ").replace("\r", " ").trim();
    }

    private static Map<String, String> parseQuery(String raw) {
        Map<String, String> out = new HashMap<>();
        if (raw == null) return out;
        for (String pair : raw.split("&")) {
            int i = pair.indexOf('=');
            if (i < 0) continue;
            try {
                String k = java.net.URLDecoder.decode(pair.substring(0, i), "UTF-8");
                String v = java.net.URLDecoder.decode(pair.substring(i + 1), "UTF-8");
                out.put(k, v);
            } catch (Exception ignored) {
            }
        }
        return out;
    }
}
