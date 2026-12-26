/*
 * SecLab · Fastjson 靶场服务端
 *
 * 这个程序本身没有"漏洞代码"，它只做了一件所有 Java Web 系统都会做的事：
 * 把 HTTP 请求体里的 JSON 交给 fastjson 反序列化成对象。漏洞来自
 * fastjson 1.2.24 / 1.2.47 的 autoType 机制 —— JSON 里的 @type 字段
 * 会被当成"实例化哪个类"，于是 com.sun.rowset.JdbcRowSetImpl 这种
 * 自带 setter 副作用的类就成了入口。
 *
 * 三个 JVM 进程共用这份 class，区别只在 start.sh 里的 classpath 和参数：
 *   19600 / 1.2.24 / trustURLCodebase=true  L1 探测 + L2 完整 RCE
 *   19601 / 1.2.47 / trustURLCodebase=true  L3 绕过 autoType 黑名单
 *   19602 / 1.2.83 / safeMode=true          L4 修复对照
 *
 * 触发点全文只有下面那一处 JSON.parseObject(body)，其余都是让 HTTP
 * 能收发而写的样板。异常照常返回给调用方 —— 因为 fastjson 包装异常时
 * JNDI lookup 往往已经发生，看响应判断成败是最经典的误判之一。
 */

import com.alibaba.fastjson.JSON;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.Executors;

public class Main {

    private static String label;

    public static void main(String[] args) throws Exception {
        final int port = Integer.parseInt(args[0]);
        label = args.length > 1 ? args[1] : "unknown";

        HttpServer server = HttpServer.create(new InetSocketAddress("0.0.0.0", port), 0);
        server.createContext("/", Main::serve);

        // JNDI lookup 是同步阻塞的：LDAP 不回包时一个请求会卡住整个线程。
        // 默认单线程的 HttpServer 会把后续探测全堵住，所以给个线程池。
        server.setExecutor(Executors.newFixedThreadPool(8));
        server.start();

        System.out.println("[app] port=" + port + " label=" + label
                + " safeMode=" + System.getProperty("fastjson.parser.safeMode", "false"));
    }

    private static void serve(HttpExchange ex) throws IOException {
        String path = ex.getRequestURI().getPath();
        if ("GET".equals(ex.getRequestMethod())) {
            String body = "SecLab Fastjson target\n"
                    + "  label = " + label + "\n"
                    + "  POST /parse  with raw JSON body\n"
                    + "  e.g.  curl -X POST -H 'Content-Type: application/json' "
                    + "--data '{\"name\":\"seclab\"}' http://HOST/parse\n";
            send(ex, 200, body);
            return;
        }

        if (!"POST".equals(ex.getRequestMethod())) {
            send(ex, 405, "method not allowed");
            return;
        }

        String json = readAll(ex.getRequestBody());

        /*
         * 唯一的触发点。
         *
         * 故意用两参数重载 parseObject(String)：它会按 JSON 里的 @type
         * 自动选类。写 parseObject(body, User.class) 那种指定目标类型的
         * 写法就没这个副作用了 —— 差别正是这一关要讲的东西。
         *
         * 返回值里把 parse 成功/失败和异常头原样回显，是为了 L4 能对比
         * "safeMode 下明确报错" 与 "1.2.24/1.2.47 表面报错但已外带" 的区别。
         */
        String verdict;
        String detail;
        try {
            Object obj = JSON.parseObject(json);
            verdict = "OK";
            detail = obj == null ? "null" : obj.getClass().getName();
        } catch (Throwable t) {
            verdict = "ERROR";
            detail = t.getClass().getName() + ": " + String.valueOf(t.getMessage());
            if (detail.length() > 300) {
                detail = detail.substring(0, 300);
            }
        }

        String body = "label=" + label + "\n"
                + "path=" + path + "\n"
                + "parse=" + verdict + "\n"
                + "detail=" + detail + "\n"
                + "echo=" + json + "\n";
        send(ex, 200, body);
    }

    private static String readAll(InputStream in) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int n;
        while ((n = in.read(buf)) != -1) {
            bos.write(buf, 0, n);
        }
        return new String(bos.toByteArray(), StandardCharsets.UTF_8);
    }

    private static void send(HttpExchange ex, int code, String text) throws IOException {
        byte[] out = text.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "text/plain; charset=utf-8");
        ex.sendResponseHeaders(code, out.length);
        ex.getResponseBody().write(out);
        ex.close();
    }
}
