package listener

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ─── 监听器 TLS 证书：未配置时自动生成自签证书 ───────────────────────────────
//
// 背景（v1.5.0 修复）：`listener.protocol: https` + `tls_enabled: true` 但
// `cert_file`/`key_file` 留空时，旧实现会在 Start() 里**静默降级成明文 HTTP**
// 并照常打印 "HTTP polling listener started on http://..."：服务端看起来"起来了"，
// 但按 https 构建的载荷拿 TLS 握手去打一个明文端口，永远上不了线；操作员用
// `curl http://…` 一测又是 200，于是只能得出"https 载荷有问题"的错误结论。
//
// 现在的策略：
//   - 只要协议是 https 或 tls_enabled=true，就**必须**真的提供 TLS；
//   - 没配证书时自动生成一份自签证书（植入端 InsecureSkipVerify / 域前置本来就不校验证书），
//     让"配了 https 就能用"成立，而不是悄悄退回明文；
//   - 生成失败才让启动失败，并把原因原样抛给调用方（不再假装启动成功）。
const selfSignedCommonName = "toshell-c2"

// tlsCertDir 自签证书落盘目录（测试可覆盖，避免写进仓库工作目录）。
var tlsCertDir = filepath.Join("data", "tls")

// EnsureSelfSignedCert 确保 dir 下有一份可用的自签证书，返回证书/私钥路径。
// hosts 里给 bind host、public_host 等，会作为 SAN 写入（IP 解析成 IP SAN）。
func EnsureSelfSignedCert(dir string, hosts ...string) (certPath, keyPath string, err error) {
	if strings.TrimSpace(dir) == "" {
		dir = filepath.Join("data", "tls")
	}
	if err = os.MkdirAll(dir, 0o700); err != nil {
		return "", "", fmt.Errorf("创建证书目录失败: %w", err)
	}
	certPath = filepath.Join(dir, "c2-selfsigned.crt")
	keyPath = filepath.Join(dir, "c2-selfsigned.key")

	// 已有且仍可用（能配对、未过期）→ 直接复用，避免每次重启换证书
	if cert, cerr := tls.LoadX509KeyPair(certPath, keyPath); cerr == nil && len(cert.Certificate) > 0 {
		if leaf, perr := x509.ParseCertificate(cert.Certificate[0]); perr == nil {
			if time.Now().Before(leaf.NotAfter.Add(-24 * time.Hour)) {
				return certPath, keyPath, nil
			}
		}
	}

	priv, gerr := rsa.GenerateKey(rand.Reader, 2048)
	if gerr != nil {
		return "", "", fmt.Errorf("生成私钥失败: %w", gerr)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: selfSignedCommonName, Organization: []string{"ToShell"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	seen := map[string]bool{}
	addHost := func(h string) {
		h = strings.TrimSpace(h)
		if h == "" || h == "0.0.0.0" || h == "::" || seen[h] {
			return
		}
		seen[h] = true
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
			return
		}
		// host:port 形式（public_host 可能带端口）
		if hh, _, err := net.SplitHostPort(h); err == nil {
			seen[hh] = true
			if ip := net.ParseIP(hh); ip != nil {
				tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
				return
			}
			tmpl.DNSNames = append(tmpl.DNSNames, hh)
			return
		}
		tmpl.DNSNames = append(tmpl.DNSNames, h)
	}
	tmpl.DNSNames = append(tmpl.DNSNames, "localhost")
	tmpl.IPAddresses = append(tmpl.IPAddresses, net.ParseIP("127.0.0.1"), net.ParseIP("::1"))
	for _, h := range hosts {
		addHost(h)
	}
	if hn, herr := os.Hostname(); herr == nil {
		addHost(hn)
	}

	der, cerr := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if cerr != nil {
		return "", "", fmt.Errorf("签发自签证书失败: %w", cerr)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})
	if werr := os.WriteFile(certPath, certPEM, 0o600); werr != nil {
		return "", "", fmt.Errorf("写证书文件失败: %w", werr)
	}
	if werr := os.WriteFile(keyPath, keyPEM, 0o600); werr != nil {
		return "", "", fmt.Errorf("写私钥文件失败: %w", werr)
	}
	return certPath, keyPath, nil
}

// ensureListenerCert 解析"这个监听器实际该用哪份证书"：
// 显式配置优先；缺失则生成/复用自签证书（返回 generated=true 供日志提示）。
func ensureListenerCert(certFile, keyFile, host, publicHost string) (cert, key string, generated bool, err error) {
	certFile = strings.TrimSpace(certFile)
	keyFile = strings.TrimSpace(keyFile)
	if certFile != "" && keyFile != "" {
		return certFile, keyFile, false, nil
	}
	cert, key, err = EnsureSelfSignedCert(tlsCertDir, host, publicHost)
	if err != nil {
		return "", "", false, err
	}
	return cert, key, true, nil
}

// certFingerprint 计算 PEM 证书的公钥指纹（sha256 of DER，大写冒号分隔）。
func certFingerprintPEM(certFile string) string {
	b, err := os.ReadFile(certFile)
	if err != nil {
		return ""
	}
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "CERTIFICATE" {
		return ""
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(leaf.Raw)
	out := make([]string, 0, len(sum))
	for _, c := range sum {
		out = append(out, strings.ToUpper(fmt.Sprintf("%02x", c)))
	}
	return strings.Join(out, ":")
}
