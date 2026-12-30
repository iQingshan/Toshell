package builder

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// issue #22 排查中发现：msys2 mingw64 的 cc1.exe 依赖同目录 DLL，服务端进程 PATH
// 里没有 msys bin 时 cc1 以 STATUS_DLL_NOT_FOUND 静默退出（C build failed, output 为空）。
// withPathPrefix 负责把 gcc 所在目录前置到子进程 PATH。
func TestWithPathPrefix(t *testing.T) {
	sep := string(os.PathListSeparator)
	// 测试用路径不能带盘符冒号：Linux 上 os.PathListSeparator 也是 ':'，会把
	// `C:\...` 拆成 `C` 和 `\...`（CI 的 ubuntu runner 上曾因此误报）。
	// 用 filepath.Join 生成当前平台风格、无冒号的路径。
	dir := filepath.Join("opt", "mingw64", "bin")

	out := withPathPrefix([]string{"FOO=1", "Path=/usr/bin"}, dir)
	found := false
	for _, kv := range out {
		if len(kv) >= 5 && strings.EqualFold(kv[:5], "PATH=") {
			found = true
			if want := dir + sep + "/usr/bin"; kv[5:] != want {
				t.Fatalf("PATH=%q, want %q", kv[5:], want)
			}
		}
	}
	if !found {
		t.Fatal("PATH entry lost")
	}

	// 已有该目录 → 不重复前置
	out2 := withPathPrefix(out, dir)
	for _, kv := range out2 {
		if len(kv) >= 5 && strings.EqualFold(kv[:5], "PATH=") {
			if strings.Count(strings.ToLower(kv[5:]), strings.ToLower(dir)) != 1 {
				t.Fatalf("dir duplicated: %q", kv[5:])
			}
		}
	}

	// 环境里没有 PATH → 补一条
	out3 := withPathPrefix([]string{"FOO=1"}, dir)
	if len(out3) != 2 || out3[1] != "PATH="+dir {
		t.Fatalf("missing PATH not appended: %v", out3)
	}
}
