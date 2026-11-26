/*
 * Victim.java —— 存在 JNDI 注入的程序（模拟真实业务里"把用户输入拼进 lookup"的写法）
 *
 * 真实场景里这个参数可能来自：
 *   - HTTP 请求头 / 参数（Log4Shell 就是 ${jndi:ldap://...} 进了日志）
 *   - 配置文件、消息体、反序列化数据
 * 这里简化成命令行参数，方便我们控制注入的 URL。
 *
 * 注意代码本身没有任何"漏洞函数"，问题在于：lookup 的参数完全由外部决定。
 */
import javax.naming.Context;
import javax.naming.InitialContext;

public class Victim {
    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            System.err.println("用法: java Victim <jndi-url>");
            System.exit(1);
        }
        String url = args[0];
        System.out.println("[Victim] 准备 lookup: " + url);
        Context ctx = new InitialContext();
        Object obj = ctx.lookup(url);
        System.out.println("[Victim] lookup 返回对象: " + obj);
    }
}
