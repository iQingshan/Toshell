package listener

import (
	"crypto/tls"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"toshell/internal/server/config"
)

// freePort 拿一个当前空闲的端口，用于真实 bind 的 TLS 测试。
func freePort(t *testing.T) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen :0: %v", err)
	}
	defer ln.Close()
	return uint16(ln.Addr().(*net.TCPAddr).Port)
}

// TestEnsureSelfSignedCertReused 自签证书应当生成一次并复用，不每次重启换证书。
func TestEnsureSelfSignedCertReused(t *testing.T) {
	dir := t.TempDir()
	cert1, key1, err := EnsureSelfSignedCert(dir, "127.0.0.1", "c2.example.com:8443")
	if err != nil {
		t.Fatalf("first generate: %v", err)
	}
	if _, err := tls.LoadX509KeyPair(cert1, key1); err != nil {
		t.Fatalf("generated cert unloadable: %v", err)
	}
	before, err := os.ReadFile(cert1)
	if err != nil {
		t.Fatalf("read cert: %v", err)
	}
	cert2, key2, err := EnsureSelfSignedCert(dir, "127.0.0.1")
	if err != nil {
		t.Fatalf("second generate: %v", err)
	}
	if cert1 != cert2 || key1 != key2 {
		t.Fatalf("paths changed: %s/%s vs %s/%s", cert1, key1, cert2, key2)
	}
	after, err := os.ReadFile(cert2)
	if err != nil {
		t.Fatalf("read cert again: %v", err)
	}
	if string(before) != string(after) {
		t.Fatal("cert regenerated on second call, want reuse")
	}
	if fp := certFingerprintPEM(cert1); len(fp) < 32 {
		t.Fatalf("fingerprint looks wrong: %q", fp)
	}
}

// TestHTTPSListenerEnabledWithoutCertFiles 核心回归：protocol=https + 未配 cert_file/key_file
// 必须真的提供 TLS（自动生成自签证书），绝不允许静默降级成明文 HTTP。
// 旧行为：明文监听 → 按 https 构建的载荷永远上不了线；curl http 却能 200。
func TestHTTPSListenerEnabledWithoutCertFiles(t *testing.T) {
	old := tlsCertDir
	tlsCertDir = t.TempDir()
	defer func() { tlsCertDir = old }()

	port := freePort(t)
	l, err := NewHTTPListener(&config.ListenerConfig{
		ID:            "tls-test",
		Host:          "127.0.0.1",
		Port:          port,
		Protocol:      "https",
		TLSEnabled:    true,
		EncryptionKey: "0123456789abcdef0123456789abcdef",
	}, nil, nil)
	if err != nil {
		t.Fatalf("NewHTTPListener: %v", err)
	}
	if err := l.Start(); err != nil {
		t.Fatalf("Start with https should succeed via self-signed cert, got: %v", err)
	}
	defer l.Stop()

	if fp := l.CertFingerprint(); fp == "" {
		t.Fatal("cert fingerprint empty: TLS may not be active")
	}

	// 1) TLS 握手必须成功（植入端就是这条路径）
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))), &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // 自签证书测试
	})
	if err != nil {
		t.Fatalf("TLS handshake failed (listener is NOT serving https): %v", err)
	}
	conn.Close()

	// 2) 明文 HTTP 打过来不能拿到正常的 C2/拟态响应（证明没有降级成裸 HTTP）。
	// Go 的 http.Server 在 TLS 端口收到明文请求会回 400 "client sent an HTTP request
	// to an HTTPS server"，所以这里既接受连接级错误，也接受 400，但绝不能是 200。
	client := &http.Client{Timeout: 3 * time.Second}
	if resp, err := client.Get("http://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))) + "/"); err == nil {
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("plain HTTP request returned %d: listener is not TLS-only (silent plaintext downgrade?)", resp.StatusCode)
		}
	}

	// 3) https 请求必须能拿到拟态响应
	httpsClient := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, //nolint:gosec
	}
	resp, err := httpsClient.Get("https://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))) + "/")
	if err != nil {
		t.Fatalf("https GET failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("https GET status = %d, want 200", resp.StatusCode)
	}
}

// TestHTTPSListenerUsesConfiguredCert 配了证书就用配的，不生成自签。
func TestHTTPSListenerUsesConfiguredCert(t *testing.T) {
	old := tlsCertDir
	tlsCertDir = t.TempDir()
	defer func() { tlsCertDir = old }()

	dir := t.TempDir()
	cert, key, err := EnsureSelfSignedCert(dir, "127.0.0.1")
	if err != nil {
		t.Fatalf("generate cert: %v", err)
	}
	port := freePort(t)
	l, err := NewHTTPListener(&config.ListenerConfig{
		ID:            "tls-test2",
		Host:          "127.0.0.1",
		Port:          port,
		Protocol:      "https",
		TLSEnabled:    true,
		CertFile:      cert,
		KeyFile:       key,
		EncryptionKey: "0123456789abcdef0123456789abcdef",
	}, nil, nil)
	if err != nil {
		t.Fatalf("NewHTTPListener: %v", err)
	}
	if err := l.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer l.Stop()

	if l.certFile != cert {
		t.Fatalf("listener used %q, want configured %q", l.certFile, cert)
	}
	if _, err := os.Stat(filepath.Join(tlsCertDir, "c2-selfsigned.crt")); err == nil {
		t.Fatal("self-signed cert generated even though cert_file/key_file were configured")
	}
}
