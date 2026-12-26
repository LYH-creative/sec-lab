/*
"压缩壳 loader" 演示：把 gzip 压缩过的 payload 用 go:embed 嵌进来，
运行时解压到临时文件、执行、清理。

纯教学目的，演示的是【压缩壳 / 打包器】的形态：
    - 磁盘上的 loader 文件本身 strings 看不到 payload 的明文特征（gzip 压缩后
      字节没有可读串；压缩数据还会把全文件熵抬高）
    - 真正要跑的字节在运行时才从 embed 的 gzip 数据里解压出来
    - 正常运行输出应与 xorstr_stripped 一致

边界：这只是"静态特征消隐"的原理验证，不是免杀产品，不针对任何杀软做对抗；
loader 自己仍是 Go 可执行文件，运行时行为（写临时文件、exec）是可被观测的。
payload_gz.bin 由 build.py 生成（gzip.compress(xorstr_stripped, 9, mtime=0)）。
*/
package main

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
)

//go:embed payload_gz.bin
var embedded []byte

func gunzip(data []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	return io.ReadAll(zr)
}

func main() {
	fmt.Println("[loader] embedded(gzip) size:", len(embedded))
	raw, err := gunzip(embedded)
	if err != nil {
		fmt.Println("[loader] gunzip error:", err)
		os.Exit(1)
	}

	tmp := filepath.Join(os.TempDir(), "evasion-lab-payload-demo")
	if err := os.WriteFile(tmp, raw, 0o755); err != nil {
		fmt.Println("[loader] write error:", err)
		os.Exit(1)
	}
	defer os.Remove(tmp)

	out, err := exec.Command(tmp).CombinedOutput()
	if err != nil {
		fmt.Println("[loader] exec error:", err)
		fmt.Print(string(out))
		os.Exit(1)
	}
	fmt.Println("[loader] payload output:")
	fmt.Print(string(out))
	fmt.Println("[loader] temp payload removed")
}
