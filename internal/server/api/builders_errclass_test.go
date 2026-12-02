package api

import (
	"errors"
	"fmt"
	"testing"
)

// TestIsToolchainBuildError 是 issue #20 的回归：构建失败时状态码要能落在 400（可自助修复）而不是 500。
func TestIsToolchainBuildError(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"mingw 缺失", errors.New("DLL 载荷需要与目标架构一致的 mingw-w64 gcc：请求 amd64，但本机只有 i686-w64-mingw32"), true},
		{"c-shared 失败", fmt.Errorf("DLL 构建失败（c-shared + mingw）：exit status 2"), true},
		{"CGO 被禁", errors.New("CGO_ENABLED=0 时无法编译 c-shared"), true},
		{"格式不支持", errors.New("DLL 载荷目前只支持 Windows（当前目标：linux）"), true},
		{"garble 不可用", errors.New("garble: 需要 Go >= 1.26"), true},
		{"导出名非法", errors.New("dll_export 不是合法的 C 标识符"), false},
		{"未知下游错误", errors.New("write /tmp/x: no space left on device"), false},
	}
	for _, c := range cases {
		if got := isToolchainBuildError(c.err); got != c.want {
			t.Fatalf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

// TestProfileLabel 自查表里的档位文案（构建响应出现给操作员看）。
func TestProfileLabel(t *testing.T) {
	if got := profileLabel("light"); got == "" || got == "full（全功能）" {
		t.Fatalf("light 标签错误: %q", got)
	}
	if got := profileLabel(""); got != "full（全功能）" {
		t.Fatalf("空档位应回落 full，实际 %q", got)
	}
}
