package listener

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// issue #23：直传落盘后额外硬链接一份原始文件名 + meta 记录 saved_path。
func TestProcessFileDownChunkHardlinksOriginalFilename(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	tmp := t.TempDir()
	if err := os.Chdir(tmp); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	defer func() { _ = os.Chdir(wd) }()

	const sid = "0123456789abcdef"
	payload := []byte("hello transfer world")
	chunk := fileDownChunk{
		TransferID: "4242-1700000000000",
		Filename:   "app.jar",
		Size:       int64(len(payload)),
		Offset:     0,
		Done:       false,
		Data:       base64.StdEncoding.EncodeToString(payload),
	}
	if n, err := processFileDownChunk(sid, chunk); err != nil || n != len(payload) {
		t.Fatalf("data chunk: n=%d err=%v", n, err)
	}
	done := chunk
	done.Data = ""
	done.Done = true
	if _, err := processFileDownChunk(sid, done); err != nil {
		t.Fatalf("done chunk: %v", err)
	}

	dir := filepath.Join("data", "transfers", sid)
	raw, err := os.ReadFile(filepath.Join(dir, chunk.TransferID))
	if err != nil {
		t.Fatalf("opaque transfer file missing: %v", err)
	}
	if string(raw) != string(payload) {
		t.Fatalf("transfer content = %q, want %q", raw, payload)
	}
	// 原始文件名硬链接（issue #23：服务器上能直接找到 app.jar）
	named, err := os.ReadFile(filepath.Join(dir, "app.jar"))
	if err != nil {
		t.Fatalf("named hardlink missing: %v", err)
	}
	if string(named) != string(payload) {
		t.Fatalf("named content = %q, want %q", named, payload)
	}
	// meta 带 saved_path
	metaRaw, err := os.ReadFile(filepath.Join(dir, chunk.TransferID+".meta"))
	if err != nil {
		t.Fatalf("meta missing: %v", err)
	}
	var meta struct {
		TransferID string `json:"transfer_id"`
		Filename   string `json:"filename"`
		Size       int64  `json:"size"`
		SavedPath  string `json:"saved_path"`
	}
	if err := json.Unmarshal(metaRaw, &meta); err != nil {
		t.Fatalf("meta json: %v", err)
	}
	if meta.TransferID != chunk.TransferID || meta.Filename != "app.jar" || meta.Size != chunk.Size {
		t.Fatalf("meta = %+v", meta)
	}
	if meta.SavedPath == "" || !strings.HasSuffix(filepath.ToSlash(meta.SavedPath), "app.jar") {
		t.Fatalf("saved_path = %q, want .../app.jar", meta.SavedPath)
	}
}

func TestSanitizeTransferFilename(t *testing.T) {
	cases := map[string]string{
		"app.jar":                         "app.jar",
		`C:\Users\x\app.jar`:              "app.jar",
		"../../etc/passwd":                "passwd",
		"":                                "",
		".":                               "",
		"..":                              "",
		"a<b>c:d\"e|f?g*h":                "a_b_c_d_e_f_g_h",
		"weird\x00name\n":                 "weird_name",
		strings.Repeat("a", 200) + ".bin": strings.Repeat("a", 116) + ".bin",
	}
	for in, want := range cases {
		if got := sanitizeTransferFilename(in); got != want {
			t.Errorf("sanitizeTransferFilename(%q) = %q, want %q", in, got, want)
		}
	}
}
