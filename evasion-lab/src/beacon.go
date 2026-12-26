/*
静态混淆实验的基线源码（明文版）。

这是一个纯打印的良性程序：不联网、不执行任何命令、不写文件，只用几个
"看起来像 beacon 的字符串"作为静态特征，让接下来的 strings / 熵 / 符号
对比有东西可测。不要把它当成真的 C2 客户端。

特征串故意写成常量，编译后会在二进制的字符串区里以明文出现：
    BEACON-7f3a9c-heartbeat
    c2.evasion-lab.example
    /beacon/checkin
    EvasionLabBeacon/0.1
    MAGIC-MARKER-STATIC-DETECTION
*/
package main

import (
	"fmt"
	"time"
)

const (
	beaconID   = "BEACON-7f3a9c-heartbeat"
	c2Host     = "c2.evasion-lab.example"
	c2Path     = "/beacon/checkin"
	userAgent  = "EvasionLabBeacon/0.1"
	demoMarker = "MAGIC-MARKER-STATIC-DETECTION"
)

func main() {
	fmt.Println("beacon:", beaconID)
	fmt.Println("would contact:", c2Host, c2Path)
	fmt.Println("user-agent:", userAgent)
	fmt.Println("marker:", demoMarker)
	fmt.Println("note: benign demo, no network, no command execution")
	time.Sleep(10 * time.Millisecond)
}
