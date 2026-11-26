package lab.rasp;

import java.io.File;
import java.lang.instrument.Instrumentation;

/**
 * Java Agent 入口 —— RASP 的「安装器」。
 *
 * 通过 -javaagent:/opt/rasp/rasp-agent.jar 在 JVM 启动时加载。
 * premain() 在 main() 之前执行，负责三件事：
 *
 *   1. 把 agent jar 追加到 Bootstrap ClassLoader 搜索路径。
 *      因为插桩代码引用了 lab.rasp.RaspGuard，而目标类是 java.lang.Runtime 这类
 *      bootstrap 类。不追加的话，核心类里会解析不到 RaspGuard，直接 NoClassDefFoundError。
 *
 *   2. 注册 ClassFileTransformer，拦截之后的类加载。
 *
 *   3. retransform 已经加载的核心类。
 *      java.lang.Runtime / ProcessBuilder 在 JVM 启动早期就被加载了，
 *      根本不会走第 2 步。必须主动触发重转换，探针才装得上。
 *      这也是真实 RASP 的一个工程细节：光注册 transformer 是不够的。
 *
 * agent manifest 里必须声明：
 *   Premain-Class: lab.rasp.RaspAgent
 *   Can-Retransform-Classes: true
 */
public final class RaspAgent {

    private RaspAgent() {}

    public static void premain(String args, Instrumentation inst) throws Exception {
        String agentPath = System.getProperty("rasp.agent.path");
        if (agentPath != null) {
            inst.appendToBootstrapClassLoaderSearch(new java.util.jar.JarFile(agentPath));
        }

        inst.addTransformer(new RaspTransformer(), true);

        // 主动重转换已经加载的核心类（找不到就跳过，兼容不同 JDK 版本）。
        // 关键：只碰本关真正启用了 hook 的类。retransformClasses() 本身就会
        // 改变 JVM 内部类的反射元数据——哪怕 transform 返回 null 不修改字节码，
        // 被 retransform 过的 java.lang.UNIXProcess 构造器在反射时也会报
        // IllegalAccessException。L2 不 hook UNIXProcess，就绝不能 retransform 它。
        java.util.Set<String> hooks = new java.util.HashSet<String>();
        String csv = System.getProperty("rasp.hooks", "");
        if (csv != null) {
            for (String s : csv.split(",")) if (s != null && !s.trim().isEmpty()) hooks.add(s.trim());
        }
        for (String internalName : RaspTransformer.TARGET_CLASSES) {
            if (!RaspTransformer.classNeedsHook(internalName, hooks)) continue;
            String className = internalName.replace('/', '.');
            try {
                Class<?> c = Class.forName(className);
                inst.retransformClasses(c);
                System.err.println("[RASP] instrumented " + className);
            } catch (Throwable t) {
                System.err.println("[RASP] skip " + className + ": " + t.getClass().getSimpleName());
            }
        }
        System.err.println("[RASP] agent ready, level="
                + System.getProperty("rasp.level", "?"));
    }
}
