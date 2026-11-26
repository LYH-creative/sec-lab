package lab.rasp;

import java.io.FileWriter;
import java.io.IOException;
import java.io.PrintWriter;
import java.net.InetSocketAddress;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

/**
 * RASP 检测引擎 —— 整个靶场的「大脑」。
 *
 * 为什么这个类要放进 bootstrap classpath？
 *   因为我们会把 check() 调用插桩到 java.lang.Runtime、java.io.FileInputStream
 *   这些 JDK 核心类里。核心类由 Bootstrap ClassLoader 加载，它看不到应用 classpath
 *   里的类。所以 RaspAgent 在 premain 里用 appendToBootstrapClassLoaderSearch()
 *   把 agent jar 塞进 bootstrap 搜索路径，插进去的 INVOKESTATIC 才能解析到本类。
 *
 * 也正因为它跑在 bootstrap 层，这里只能使用 JDK 自带的类（java.* / com.sun.*），
 * 不能用任何第三方库。
 *
 * 检测逻辑分三层，由 JVM 参数控制，正好对应不同关卡的「防护强度」：
 *   1. hooks 黑名单：sinkId 不在启用列表里 —— 根本没 hook，直接放行。
 *   2. request-thread 上下文：只有被 markRequest() 标记过的线程才检查。
 *      这是真实 RASP 常见的性能取舍（OpenRASP 的 doCheck 只查请求线程）。
 *      攻击者把命令丢进子线程，子线程没有标记，就绕过了。
 *   3. caller-check 调用栈：只有调用者来自受保护的业务包才检查。
 *      脚本引擎（Nashorn）发起的调用，栈里是 jdk.nashorn.*，不在保护名单，放行。
 *
 * 每次判定都写日志，exp 跑完可以对比「哪条被拦、哪条被放」，这是靶场的实证材料。
 */
public final class RaspGuard {

    private RaspGuard() {}

    // ---- 由 -Drasp.* 系统属性注入的配置 ----
    private static final Set<String> HOOKS = parseSet(System.getProperty("rasp.hooks", ""));
    private static final String MODE = System.getProperty("rasp.mode", "blacklist");
    private static final String LEVEL = System.getProperty("rasp.level", "?");
    private static final String LOG_PATH = System.getProperty("rasp.log", "/tmp/rasp.log");
    private static final String PROTECTED_CALLERS =
            System.getProperty("rasp.protected.callers", "lab.app.");

    private static volatile boolean enabled =
            Boolean.parseBoolean(System.getProperty("rasp.enabled", "true"));

    // 标记「当前线程处于 HTTP 请求处理中」，L4 用
    private static final ThreadLocal<Boolean> REQUEST =
            new ThreadLocal<Boolean>() {
                @Override protected Boolean initialValue() { return Boolean.FALSE; }
            };

    static {
        // L8：RASP 自身的管理接口。真实产品常有本地管理端口，一旦无鉴权 + 应用有 SSRF，
        // 攻击者就能从外部把防护整个关掉。这里故意复刻这个设计缺陷。
        String adminPort = System.getProperty("rasp.admin.port");
        if (adminPort != null && !adminPort.isEmpty()) {
            try {
                startAdmin(Integer.parseInt(adminPort));
            } catch (Exception e) {
                log("ADMIN", "failed to start admin port: " + e);
            }
        }
        log("INIT", "level=" + LEVEL + " mode=" + MODE + " hooks=" + HOOKS
                + " enabled=" + enabled);
    }

    /**
     * 把逗号分隔的 sink 列表解析成 Set，方便 O(1) 查黑名单。
     * 例："RUNTIME_EXEC,PROCESSBUILDER_START" -> {RUNTIME_EXEC, PROCESSBUILDER_START}
     */
    private static Set<String> parseSet(String csv) {
        Set<String> set = new HashSet<String>();
        if (csv == null || csv.trim().isEmpty()) return set;
        for (String part : csv.split(",")) {
            String s = part.trim();
            if (!s.isEmpty()) set.add(s);
        }
        return set;
    }

    /** 应用 handler 在入口调用，标记本线程为「请求线程」。 */
    public static void markRequest() {
        REQUEST.set(Boolean.TRUE);
    }

    /**
     * 这是被 ASM 插桩调用的唯一入口。参数只有 sinkId 一个字符串，
     * 这样插桩代码极简（LDC + INVOKESTATIC），对所有方法重载通用。
     */
    public static void check(String sink) {
        if (!enabled) {
            log("ALLOW", sink + " | reason=RASP_DISABLED");
            return;
        }
        if (!HOOKS.contains(sink)) {
            log("ALLOW", sink + " | reason=SINK_NOT_HOOKED");
            return;
        }
        // 文件读取 sink 的特殊处理：只拦「业务代码发起」的读取。
        // 为什么？JVM 自己就大量使用 FileInputStream：启动时读 jar/class，
        // 甚至 HTTP 线程里初始化 java.util.Currency 都会读 locale 资源文件。
        // 若一律拦截，L6 进程会被自己的 RASP 拦死（ExceptionInInitializerError）。
        // 真实 RASP 同理：靠调用上下文区分「业务读敏感文件」和「框架自己读配置」。
        if ("FILEINPUTSTREAM_INIT".equals(sink)) {
            if (!Boolean.TRUE.equals(REQUEST.get())) {
                log("ALLOW", sink + " | reason=JVM_INTERNAL_NOT_REQUEST");
                return;
            }
            if (!immediateCallerIsApp()) {
                log("ALLOW", sink + " | reason=JDK_INTERNAL_FILE_READ top=" + firstCaller());
                return;
            }
        }
        if ("request-thread".equals(MODE) && !Boolean.TRUE.equals(REQUEST.get())) {
            log("ALLOW", sink + " | reason=NO_REQUEST_CONTEXT thread="
                    + Thread.currentThread().getName());
            return;
        }
        if ("caller-check".equals(MODE) && !isProtectedCaller()) {
            log("ALLOW", sink + " | reason=UNTRUSTED_CALLER top=" + firstCaller());
            return;
        }
        log("BLOCK", sink + " | stack=" + shortStack());
        throw new SecurityException("RASP blocked: " + sink);
    }

    /**
     * 从当前调用栈里找第一个「非 RASP、非被插桩 JDK 类」的帧，
     * 看它是不是业务包（默认 lab.app.）发起的。
     * Nashorn 脚本引擎发起时，这里会是 jdk.nashorn.*，于是被判定为可信、放行。
     */
    private static boolean isProtectedCaller() {
        StackTraceElement[] st = Thread.currentThread().getStackTrace();
        for (StackTraceElement e : st) {
            String cn = e.getClassName();
            // 跳过 RASP 自身、getStackTrace 的 Thread 帧、以及被插桩的 JDK 类本身，
            // 取第一个「真实调用者」判断。漏跳 java.lang.Thread 会让它成为第一帧，
            // 导致业务调用被误判为 UNTRUSTED_CALLER 而放行。
            if (cn.startsWith("lab.rasp.")) continue;
            if (cn.equals("java.lang.Thread")) continue;
            if (cn.equals("java.lang.Runtime") || cn.equals("java.lang.ProcessBuilder")
                    || cn.equals("java.lang.UNIXProcess") || cn.equals("java.lang.ProcessImpl")
                    || cn.equals("java.io.FileInputStream")) continue;
            return cn.startsWith(PROTECTED_CALLERS);
        }
        return false;
    }

    /**
     * 只看紧挨着 FileInputStream 的第一帧是谁 —— 这决定是不是业务代码发起的读取。
     *
     * 不能扫描整个栈：HTTP 请求线程的栈深处一定有 lab.app.LabServer$Router.handle，
     * 那样连 java.util.Currency 初始化读 locale 文件都会被误判成业务读取。
     * 这里跳过 RaspGuard / getStackTrace / FileInputStream 构造器重载本身的帧，
     * 取第一个「真实调用者」。业务读是 lab.app.LabServer.readByFis，拦；
     * Currency 初始化是 java.util.Currency$1.run，放行。
     */
    private static boolean immediateCallerIsApp() {
        StackTraceElement[] st = Thread.currentThread().getStackTrace();
        for (StackTraceElement e : st) {
            String cn = e.getClassName();
            if (cn.startsWith("lab.rasp.")) continue;
            if (cn.equals("java.lang.Thread")) continue;
            if (cn.equals("java.io.FileInputStream")) continue;
            return cn.startsWith(PROTECTED_CALLERS);
        }
        return false;
    }

    /** 取调用栈里第一个非 RASP 帧的类名，仅用于日志。 */
    private static String firstCaller() {
        StackTraceElement[] st = Thread.currentThread().getStackTrace();
        for (StackTraceElement e : st) {
            if (!e.getClassName().startsWith("lab.rasp.")) return e.getClassName();
        }
        return "?";
    }

    /** 精简调用栈字符串，写进日志方便对照。 */
    private static String shortStack() {
        StackTraceElement[] st = Thread.currentThread().getStackTrace();
        StringBuilder sb = new StringBuilder();
        int n = 0;
        for (StackTraceElement e : st) {
            if (e.getClassName().startsWith("lab.rasp.")) continue;
            if (n++ >= 6) break;
            if (sb.length() > 0) sb.append(" <- ");
            sb.append(e.getClassName()).append('.').append(e.getMethodName());
        }
        return sb.toString();
    }

    /** 管理接口：/status 看状态，/disable 关防护，/enable 开回来。故意不加鉴权。 */
    private static void startAdmin(int port) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
        server.createContext("/status", ex -> reply(ex,
                "{\"level\":\"" + LEVEL + "\",\"enabled\":" + enabled
                        + ",\"hooks\":\"" + HOOKS + "\",\"mode\":\"" + MODE + "\"}"));
        server.createContext("/disable", ex -> {
            enabled = false;
            log("ADMIN", "RASP DISABLED via admin port " + port);
            reply(ex, "{\"ok\":true,\"enabled\":false}");
        });
        server.createContext("/enable", ex -> {
            enabled = true;
            log("ADMIN", "RASP ENABLED via admin port " + port);
            reply(ex, "{\"ok\":true,\"enabled\":true}");
        });
        server.setExecutor(null);
        server.start();
        log("ADMIN", "listening on 127.0.0.1:" + port);
    }

    /** 回一个最小 JSON，不引入任何库。 */
    private static void reply(HttpExchange ex, String body) throws IOException {
        byte[] b = body.getBytes("UTF-8");
        ex.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        ex.sendResponseHeaders(200, b.length);
        ex.getResponseBody().write(b);
        ex.close();
    }

    /** 追加日志。多进程写不同文件（每关一个 -Drasp.log），避免互相覆盖。 */
    private static synchronized void log(String level, String msg) {
        PrintWriter out = null;
        try {
            out = new PrintWriter(new FileWriter(LOG_PATH, true));
            out.println(System.currentTimeMillis() + " [" + LEVEL + "] " + level + " " + msg);
        } catch (IOException e) {
            // bootstrap 层不能抛出异常干扰业务，静默即可
        } finally {
            if (out != null) out.close();
        }
    }

    /** 供应用查询当前状态，渲染到页面上。 */
    public static String statusJson() {
        return "{\"level\":\"" + LEVEL + "\",\"enabled\":" + enabled
                + ",\"hooks\":\"" + HOOKS + "\",\"mode\":\"" + MODE + "\"}";
    }
}
