package lab.rasp;

import java.lang.instrument.ClassFileTransformer;

import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.commons.AdviceAdapter;

/**
 * 字节码插桩器 —— RASP 的「探针」。
 *
 * JVM 加载每个类之前都会经过 ClassFileTransformer.transform()。
 * 我们在这里用 ASM 改写目标类的字节码：在危险方法入口插入两行指令——
 *
 *     LDC  "RUNTIME_EXEC"                      // 把 sink 编号压栈
 *     INVOKESTATIC lab/rasp/RaspGuard.check    // 调用检测引擎
 *
 * 相当于给 JDK 的危险方法装了一个「摄像头」。RaspGuard 决定拦不拦，
 * 而本类决定「哪些方法被装了摄像头」——这正是 RASP 绕过的本质：
 * 攻击者换一条没装摄像头（没 hook）的等价路径，就绕过了检测。
 *
 * 为什么用 AdviceAdapter 而不是裸 MethodVisitor？
 *   构造函数里 super() 必须是第一条指令，直接往 visitCode() 插代码会造成
 *   VerifyError。AdviceAdapter.onMethodEnter() 会聪明地把代码插在 super() 之后。
 */
public final class RaspTransformer implements ClassFileTransformer {

    /**
     * 本关启用的 hook 集合。只有出现在 -Drasp.hooks 里的 sink 才真正插桩。
     *
     * 这一点很关键，不只是为了性能：
     *   ASM 重写 java.lang.UNIXProcess 这类核心类后，会改变反射访问检查的行为
     *   （插桩后的构造器在反射时表现出 public 标志，导致 lab.app 包调用报
     *   IllegalAccessException）。如果某关根本不检测 UNIXPROCESS_INIT，就压根
     *   不该碰这个类的字节码。真实 RASP 也是只插桩已启用的 hook 点。
     */
    private final java.util.Set<String> enabledHooks;

    public RaspTransformer() {
        enabledHooks = new java.util.HashSet<String>();
        String csv = System.getProperty("rasp.hooks", "");
        if (csv != null) {
            for (String s : csv.split(",")) {
                if (s != null && !s.trim().isEmpty()) enabledHooks.add(s.trim());
            }
        }
    }

    /** 目标类列表，premain 里也用它来 retransform 已加载的核心类。 */
    public static final String[] TARGET_CLASSES = {
            "java/lang/Runtime",
            "java/lang/ProcessBuilder",
            "java/lang/UNIXProcess",   // JDK8 命令执行的底层类
            "java/lang/ProcessImpl",   // 新版 JDK / 部分路径的底层类
            "java/io/FileInputStream",
    };

    @Override
    public byte[] transform(ClassLoader loader, String className,
                            java.lang.Class<?> classBeingRedefined,
                            java.security.ProtectionDomain pd,
                            byte[] classfileBuffer) {
        // 只改「本关确实启用了 hook 点」的类。
        // 这里必须尽早 return null：即使不插入任何探针，只要用 ASM 重新序列化
        // 整个类（cw.toByteArray），就可能改变 java.lang.UNIXProcess 的内部属性，
        // 导致 lab.app 包对它构造器的反射访问报 IllegalAccessException。
        // 返回 null = 完全不碰这个类的字节码，JVM 用原始版本。
        if (className == null || !shouldInstrument(className)) return null;

        final String owner = className;
        try {
            org.objectweb.asm.ClassReader cr =
                    new org.objectweb.asm.ClassReader(classfileBuffer);
            org.objectweb.asm.ClassWriter cw =
                    new org.objectweb.asm.ClassWriter(org.objectweb.asm.ClassWriter.COMPUTE_MAXS);

            ClassVisitor cv = new ClassVisitor(Opcodes.ASM9, cw) {
                @Override
                public MethodVisitor visitMethod(int access, String name, String desc,
                                                 String signature, String[] exceptions) {
                    MethodVisitor mv = super.visitMethod(access, name, desc, signature, exceptions);
                    final String sink = matchSink(owner, name);
                    // 只给本关启用的 sink 插桩；没启用的 hook 点完全不碰
                    if (sink == null || mv == null || !enabledHooks.contains(sink)) return mv;

                    return new AdviceAdapter(Opcodes.ASM9, mv, access, name, desc) {
                        @Override
                        protected void onMethodEnter() {
                            // 这两行就是注入的探针。只传 sink 字符串，
                            // 因此对所有方法重载都通用（exec 有 6 个重载）。
                            super.visitLdcInsn(sink);
                            super.visitMethodInsn(
                                    Opcodes.INVOKESTATIC,
                                    "lab/rasp/RaspGuard",
                                    "check",
                                    "(Ljava/lang/String;)V",
                                    false);
                        }
                    };
                }
            };
            // AdviceAdapter 内部用 LocalVariablesSorter，要求展开的栈帧，
            // 否则对带 try/catch 的类（ProcessBuilder/UNIXProcess）会报
            // "LocalVariablesSorter only accepts expanded frames"。
            cr.accept(cv, org.objectweb.asm.ClassReader.EXPAND_FRAMES);
            return cw.toByteArray();
        } catch (Throwable t) {
            // 插桩失败绝不能让业务崩掉，打印到 stderr 便于排查
            System.err.println("[RASP] transform failed for " + className + ": " + t);
            return null;
        }
    }

    /**
     * 判断这个类是否有「本关启用的」插桩点。
     * 类 -> 它可能包含的 sink 列表，只要有一个在启用集合里就插桩这个类。
     */
    public static boolean classNeedsHook(String cn, java.util.Set<String> hooks) {
        if ("java/lang/Runtime".equals(cn)) return hooks.contains("RUNTIME_EXEC");
        if ("java/lang/ProcessBuilder".equals(cn)) return hooks.contains("PROCESSBUILDER_START");
        if ("java/lang/UNIXProcess".equals(cn)) return hooks.contains("UNIXPROCESS_INIT");
        if ("java/lang/ProcessImpl".equals(cn)) return hooks.contains("PROCESSIMPL_INIT");
        if ("java/io/FileInputStream".equals(cn)) return hooks.contains("FILEINPUTSTREAM_INIT");
        return false;
    }

    private boolean shouldInstrument(String cn) {
        if ("java/lang/Runtime".equals(cn))
            return enabledHooks.contains("RUNTIME_EXEC");
        if ("java/lang/ProcessBuilder".equals(cn))
            return enabledHooks.contains("PROCESSBUILDER_START");
        if ("java/lang/UNIXProcess".equals(cn))
            return enabledHooks.contains("UNIXPROCESS_INIT");
        if ("java/lang/ProcessImpl".equals(cn))
            return enabledHooks.contains("PROCESSIMPL_INIT");
        if ("java/io/FileInputStream".equals(cn))
            return enabledHooks.contains("FILEINPUTSTREAM_INIT");
        return false;
    }

    /**
     * 方法 -> sinkId 映射表。这张表就是「RASP 支持检测哪些危险操作」。
     *
     * 注意：native 方法（如 UNIXProcess.forkAndExec）没有字节码，
     * 无法插桩——这是 Java 层 RASP 的理论盲区，L3 的 Unsafe 绕过就用这一点。
     */
    private static String matchSink(String owner, String name) {
        if ("java/lang/Runtime".equals(owner) && "exec".equals(name))
            return "RUNTIME_EXEC";
        if ("java/lang/ProcessBuilder".equals(owner) && "start".equals(name))
            return "PROCESSBUILDER_START";
        if ("java/lang/UNIXProcess".equals(owner) && "<init>".equals(name))
            return "UNIXPROCESS_INIT";
        if ("java/lang/ProcessImpl".equals(owner) && "<init>".equals(name))
            return "PROCESSIMPL_INIT";
        if ("java/io/FileInputStream".equals(owner) && "<init>".equals(name))
            return "FILEINPUTSTREAM_INIT";
        return null;
    }
}
