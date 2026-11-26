/*
 * JNI native 层命令执行 —— L7 的核心。
 *
 * 这个文件编译成 libnativeexec.so，被 Java 的 System.load() 加载。
 * nativePopen() 直接调用 C 标准库的 popen()，命令在操作系统层面执行，
 * 完全不经过 java.lang.Runtime / ProcessBuilder / forkAndExec 这些 Java 方法。
 *
 * 这就是 Java 层 RASP 的天花板：它 hook 的是 JVM 里的方法，
 * 而 native 代码直接跟 glibc 打交道，RASP 的探针一个都碰不到。
 * 真实攻防里对应的就是 JNI/JNA、Unsafe 之外的 native 调用面。
 */

#include <jni.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* 对应 Java 里 private static native String nativePopen(String cmd); */
JNIEXPORT jstring JNICALL Java_lab_app_LabServer_nativePopen(JNIEnv *env, jclass cls, jstring jcmd) {
    const char *cmd = (*env)->GetStringUTFChars(env, jcmd, NULL);
    if (cmd == NULL) return NULL;

    char buffer[4096];
    char result[65536];
    result[0] = '\0';

    FILE *pipe = popen(cmd, "r");
    if (pipe == NULL) {
        (*env)->ReleaseStringUTFChars(env, jcmd, cmd);
        return (*env)->NewStringUTF(env, "(popen failed)");
    }

    /* 逐行读，拼进结果缓冲；留 1 字节给结尾的 \0 */
    while (fgets(buffer, sizeof(buffer), pipe) != NULL) {
        if (strlen(result) + strlen(buffer) < sizeof(result) - 1) {
            strcat(result, buffer);
        }
    }
    pclose(pipe);
    (*env)->ReleaseStringUTFChars(env, jcmd, cmd);

    return (*env)->NewStringUTF(env, result);
}
