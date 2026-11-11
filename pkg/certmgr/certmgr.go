// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Monkfish
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at:
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package certmgr 提供证书内容的解析与校验（纯内存，不读写数据库/文件）。
// 供北向证书管理接口使用：校验通过后才落库并热生效。
package certmgr

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"time"
)

// 证书槽位
const (
	PurposeCA         = "ca"
	PurposeServerAuth = "server-auth"
	PurposeHTTPS      = "https"
	// PurposeCAPrevious 内部用途：CA 轮换后保留的旧私钥（解密存量设备密码）
	PurposeCAPrevious = "ca-previous"
)

// PublicPurposes 北向接口可见的三个槽位（ca-previous 不可直接读写）。
var PublicPurposes = []string{PurposeCA, PurposeServerAuth, PurposeHTTPS}

// 内容大小限制
const (
	MaxPEMFieldBytes = 512 << 10 // 单字段 512 KiB
	MaxRequestBytes  = 1 << 20   // 整体请求体 1 MiB
)

// MinRSABits ca/server-auth 要求的最小 RSA 位数
const MinRSABits = 2048

// 校验问题编码
const (
	CodePayloadInvalid  = "payload_invalid"
	CodePayloadTooLarge = "payload_too_large"
	CodePEMInvalid      = "pem_invalid"
	CodeKeyEncrypted    = "key_encrypted_unsupported"
	CodeKeyCertMismatch = "key_cert_mismatch"
	CodeKeyAlgoUnsup    = "key_algorithm_unsupported"
	CodeCertExpired     = "cert_expired"
	CodeNotYetValid     = "not_yet_valid"
	CodeChainInvalid    = "chain_invalid"
	CodeSANMissing      = "san_missing"
	CodeCANotSelfSigned = "ca_not_self_signed"
	CodePurposeInvalid  = "invalid_purpose"
)

// 告警编码（不阻断保存）
const (
	WarnExpiringSoon     = "expiring_soon"
	WarnSelfSigned       = "self_signed_test_only"
	WarnUnknownTrustRoot = "unknown_trust_root"
	WarnSANNotCoverHost  = "san_not_cover_host"
	WarnPreviousCARetain = "previous_ca_retained"
)

// 校验告警阈值：剩余有效期 <= 30 天
const expiringSoonDays = 30

// Issue 单条校验错误
type Issue struct {
	Field   string `json:"field"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Meta 证书元数据（落库与列表展示用）
type Meta struct {
	Subject           string    `json:"subject"`
	Issuer            string    `json:"issuer"`
	Serial            string    `json:"serial"`
	KeyType           string    `json:"key_type"`
	KeyBits           int       `json:"key_bits"`
	NotBefore         time.Time `json:"not_before"`
	NotAfter          time.Time `json:"not_after"`
	SANs              []string  `json:"sans"`
	FingerprintSHA256 string    `json:"fingerprint_sha256"`
	SPKISHA256        string    `json:"spki_sha256"`
}

// Material 校验通过后的规范化材料
type Material struct {
	CertPEM  []byte // 叶子证书（规范化 PEM）
	ChainPEM []byte // 中间/根证书（规范化 PEM，可为空）
	KeyPEM   []byte // 私钥（规范化 PEM）
	Certs    []*x509.Certificate
	Leaf     *x509.Certificate
	Signer   crypto.Signer
	Meta     Meta
}

// FullChainPEM 返回「叶子 → 中间 → 根」完整链 PEM（server-auth 下发与 https 加载用）。
func (m *Material) FullChainPEM() []byte {
	return append(append([]byte{}, m.CertPEM...), m.ChainPEM...)
}

// Options 校验选项
type Options struct {
	// Host 用于 https 证书的 SAN 覆盖提示（通常为 xfrpc_server_addr）
	Host string
}

// Result 校验结果
type Result struct {
	CertPEM  string
	ChainPEM string
	KeyPEM   string
	Material *Material
	Issues   []Issue
	Warnings []string
}

// Valid 校验是否通过
func (r *Result) Valid() bool { return len(r.Issues) == 0 }

func (r *Result) add(field, code, msg string) {
	r.Issues = append(r.Issues, Issue{Field: field, Code: code, Message: msg})
}

func (r *Result) warn(code string) {
	for _, w := range r.Warnings {
		if w == code {
			return
		}
	}
	r.Warnings = append(r.Warnings, code)
}

// NormalizePEM 统一换行、去 BOM、去首尾空白。
func NormalizePEM(s string) string {
	s = strings.TrimPrefix(s, "\ufeff")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	return s + "\n"
}

// Validate 校验证书内容。不通过时不返回 Material，调用方不得落库。
func Validate(purpose, certPEM, chainPEM, keyPEM string, opt Options) *Result {
	res := &Result{
		CertPEM:  NormalizePEM(certPEM),
		ChainPEM: NormalizePEM(chainPEM),
		KeyPEM:   NormalizePEM(keyPEM),
	}

	// V10：purpose / 空内容
	switch purpose {
	case PurposeCA, PurposeServerAuth, PurposeHTTPS:
	default:
		res.add("purpose", CodePurposeInvalid, "purpose 必须为 ca、server-auth 或 https")
		return res
	}
	if res.CertPEM == "" {
		res.add("cert_pem", CodePayloadInvalid, "cert_pem 不能为空")
		return res
	}
	if res.KeyPEM == "" {
		res.add("key_pem", CodePayloadInvalid, "key_pem 不能为空")
		return res
	}
	// V9：单字段大小
	if len(res.CertPEM) > MaxPEMFieldBytes {
		res.add("cert_pem", CodePayloadTooLarge, "cert_pem 超过 512 KiB")
	}
	if len(res.ChainPEM) > MaxPEMFieldBytes {
		res.add("chain_pem", CodePayloadTooLarge, "chain_pem 超过 512 KiB")
	}
	if len(res.KeyPEM) > MaxPEMFieldBytes {
		res.add("key_pem", CodePayloadTooLarge, "key_pem 超过 512 KiB")
	}
	if len(res.Issues) > 0 {
		return res
	}

	// V1：证书块 / 私钥块数量
	certs, err := parseCertBlocks(res.CertPEM)
	if err != nil || len(certs) == 0 {
		res.add("cert_pem", CodePEMInvalid, certParseMsg(err, "cert_pem 中未找到 CERTIFICATE 块"))
		return res
	}
	if chainPEM != "" {
		extra, err := parseCertBlocks(res.ChainPEM)
		if err != nil {
			res.add("chain_pem", CodePEMInvalid, certParseMsg(err, "chain_pem 解析失败"))
			return res
		}
		certs = appendUniqueCerts(certs, extra)
	}
	keyBlock, err := parseKeyBlock(res.KeyPEM)
	if err != nil {
		res.add("key_pem", CodePEMInvalid, err.Error())
		return res
	}

	// V2：拒绝加密私钥
	if keyBlock.Type == "ENCRYPTED PRIVATE KEY" {
		res.add("key_pem", CodeKeyEncrypted, "不支持加密私钥（ENCRYPTED PRIVATE KEY），请先解密")
		return res
	}

	// V1：私钥恰好一个块
	if keyBlocks := countKeyBlocks(res.KeyPEM); keyBlocks != 1 {
		res.add("key_pem", CodePEMInvalid, fmt.Sprintf("key_pem 必须恰好包含 1 个私钥块，当前 %d 个", keyBlocks))
		return res
	}

	signer, err := parseSigner(keyBlock)
	if err != nil {
		res.add("key_pem", CodePEMInvalid, err.Error())
		return res
	}

	// V3：公私钥配对（SPKI 对比）
	certPubDER, err := x509.MarshalPKIXPublicKey(certs[0].PublicKey)
	if err != nil {
		res.add("cert_pem", CodePEMInvalid, "无法解析证书公钥: "+err.Error())
		return res
	}
	keyPubDER, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		res.add("key_pem", CodePEMInvalid, "无法解析私钥公钥: "+err.Error())
		return res
	}
	if !bytes.Equal(certPubDER, keyPubDER) {
		res.add("key_pem", CodeKeyCertMismatch, "私钥与证书公钥不匹配")
		return res
	}

	// V4：算法约束
	keyType, keyBits := keyInfo(signer)
	switch purpose {
	case PurposeCA, PurposeServerAuth:
		if keyType != "RSA" || keyBits < MinRSABits {
			res.add("key_pem", CodeKeyAlgoUnsup,
				fmt.Sprintf("%s 槽位要求 RSA >= %d 位，当前 %s %d 位", purpose, MinRSABits, keyType, keyBits))
			return res
		}
	case PurposeHTTPS:
		if keyType == "RSA" && keyBits < MinRSABits {
			res.add("key_pem", CodeKeyAlgoUnsup, fmt.Sprintf("https 槽位 RSA 至少 %d 位，当前 %d 位", MinRSABits, keyBits))
			return res
		}
		if keyType != "RSA" && keyType != "ECDSA" {
			res.add("key_pem", CodeKeyAlgoUnsup, "https 槽位仅支持 RSA 或 ECDSA")
			return res
		}
	}

	leaf := certs[0]
	now := time.Now()

	// V5：有效期
	if !leaf.NotAfter.After(now) {
		res.add("cert_pem", CodeCertExpired, "证书已于 "+leaf.NotAfter.Format(time.RFC3339)+" 过期")
	}
	if leaf.NotBefore.After(now.Add(5 * time.Minute)) {
		res.add("cert_pem", CodeNotYetValid, "证书尚未生效："+leaf.NotBefore.Format(time.RFC3339))
	}
	if days := DaysLeft(leaf, now); days > 0 && days <= expiringSoonDays {
		res.warn(WarnExpiringSoon)
	}

	// V6：链顺序与签名（叶子 → 中间 → 根）
	for i := 0; i < len(certs)-1; i++ {
		if err := certs[i].CheckSignatureFrom(certs[i+1]); err != nil {
			res.add("chain_pem", CodeChainInvalid,
				fmt.Sprintf("证书链顺序或签名不匹配：%q 不是由 %q 签发（%v）",
					certs[i].Subject.String(), certs[i+1].Subject.String(), err))
			break
		}
	}

	// V7：https SAN
	if purpose == PurposeHTTPS {
		if len(leaf.DNSNames)+len(leaf.IPAddresses) == 0 {
			res.add("cert_pem", CodeSANMissing, "https 证书缺少 subjectAltName（DNS/IP）")
		}
		if host := strings.TrimSpace(opt.Host); host != "" && !CoverHost(leaf, host) {
			res.warn(WarnSANNotCoverHost)
		}
	}

	// V8：CA 必须自签
	if purpose == PurposeCA {
		if !leaf.IsCA || leaf.Subject.String() != leaf.Issuer.String() {
			res.add("cert_pem", CodeCANotSelfSigned, "ca 槽位必须是自签 CA 证书（IsCA=true 且 Subject==Issuer）")
		} else if err := leaf.CheckSignatureFrom(leaf); err != nil {
			res.add("cert_pem", CodeCANotSelfSigned, "ca 证书自签名校验失败: "+err.Error())
		}
	}

	// 告警：自签（https）
	if purpose == PurposeHTTPS && leaf.Subject.String() == leaf.Issuer.String() {
		res.warn(WarnSelfSigned)
	}
	// 告警：链根无法确认（仅提示，服务端无法替设备验证信任锚）
	if len(certs) == 1 && purpose == PurposeServerAuth {
		res.warn(WarnUnknownTrustRoot)
	}

	if len(res.Issues) > 0 {
		return res
	}

	// 规范化输出：叶子单独存放，其余按序存入 chain
	mat := &Material{
		CertPEM:  encodeCert(leaf),
		ChainPEM: encodeCerts(certs[1:]),
		KeyPEM:   []byte(res.KeyPEM),
		Certs:    certs,
		Leaf:     leaf,
		Signer:   signer,
		Meta: Meta{
			Subject:           leaf.Subject.String(),
			Issuer:            leaf.Issuer.String(),
			Serial:            serialHex(leaf.SerialNumber),
			KeyType:           keyType,
			KeyBits:           keyBits,
			NotBefore:         leaf.NotBefore,
			NotAfter:          leaf.NotAfter,
			SANs:              SANs(leaf),
			FingerprintSHA256: Fingerprint(leaf),
			SPKISHA256:        SPKI(leaf),
		},
	}
	res.CertPEM = string(mat.CertPEM)
	res.ChainPEM = strings.TrimSpace(string(mat.ChainPEM))
	if res.ChainPEM != "" {
		res.ChainPEM += "\n"
	}
	res.Material = mat
	return res
}

// ---------- 解析工具 ----------

func certParseMsg(err error, fallback string) string {
	if err != nil {
		return err.Error()
	}
	return fallback
}

func countKeyBlocks(text string) int {
	n := 0
	rest := []byte(text)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return n
		}
		switch b.Type {
		case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "ENCRYPTED PRIVATE KEY":
			n++
		}
	}
}

func parseCertBlocks(text string) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := []byte(text)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("PEM 块类型 %q 不是 CERTIFICATE", b.Type)
		}
		cert, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("解析证书失败: %w", err)
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, errors.New("未找到 CERTIFICATE 块")
	}
	return certs, nil
}

func appendUniqueCerts(dst, extra []*x509.Certificate) []*x509.Certificate {
	seen := make(map[string]struct{}, len(dst)+len(extra))
	for _, c := range dst {
		seen[string(c.Raw)] = struct{}{}
	}
	for _, c := range extra {
		if _, ok := seen[string(c.Raw)]; ok {
			continue
		}
		seen[string(c.Raw)] = struct{}{}
		dst = append(dst, c)
	}
	return dst
}

func parseKeyBlock(text string) (*pem.Block, error) {
	rest := []byte(text)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return nil, errors.New("key_pem 中未找到私钥块")
		}
		switch b.Type {
		case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "ENCRYPTED PRIVATE KEY":
			return b, nil
		default:
			continue
		}
	}
}

func parseSigner(b *pem.Block) (crypto.Signer, error) {
	switch b.Type {
	case "RSA PRIVATE KEY":
		return x509.ParsePKCS1PrivateKey(b.Bytes)
	case "EC PRIVATE KEY":
		return x509.ParseECPrivateKey(b.Bytes)
	case "PRIVATE KEY":
		key, err := x509.ParsePKCS8PrivateKey(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("解析 PKCS#8 私钥失败: %w", err)
		}
		signer, ok := key.(crypto.Signer)
		if !ok {
			return nil, errors.New("PKCS#8 私钥类型不支持")
		}
		return signer, nil
	case "ENCRYPTED PRIVATE KEY":
		return nil, errors.New("不支持加密私钥（ENCRYPTED PRIVATE KEY）")
	default:
		return nil, fmt.Errorf("不支持的私钥块类型: %s", b.Type)
	}
}

func keyInfo(signer crypto.Signer) (string, int) {
	switch pub := signer.Public().(type) {
	case *rsa.PublicKey:
		return "RSA", pub.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA", pub.Curve.Params().BitSize
	default:
		return "UNKNOWN", 0
	}
}

// ---------- 元数据工具 ----------

// Fingerprint 证书 DER 的 SHA-256（AA:BB:… 大写）。
func Fingerprint(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	sum := sha256.Sum256(cert.Raw)
	return colonHex(sum[:])
}

// SPKI 公钥 SPKI DER 的 SHA-256（用于公钥钉扎核对）。
func SPKI(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return colonHex(sum[:])
}

func colonHex(b []byte) string {
	h := strings.ToUpper(hex.EncodeToString(b))
	parts := make([]string, 0, len(h)/2)
	for i := 0; i+1 < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}

func serialHex(n *big.Int) string {
	if n == nil {
		return ""
	}
	h := strings.ToUpper(n.Text(16))
	if len(h)%2 == 1 {
		h = "0" + h
	}
	parts := make([]string, 0, len(h)/2)
	for i := 0; i+1 < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}

// SANs 返回证书的 DNS 与 IP SAN。
func SANs(cert *x509.Certificate) []string {
	if cert == nil {
		return nil
	}
	out := make([]string, 0, len(cert.DNSNames)+len(cert.IPAddresses))
	out = append(out, cert.DNSNames...)
	for _, ip := range cert.IPAddresses {
		out = append(out, ip.String())
	}
	return out
}

// DaysLeft 剩余整天数（已过期返回负数）。
func DaysLeft(cert *x509.Certificate, now time.Time) int {
	if cert == nil {
		return 0
	}
	return int(cert.NotAfter.Sub(now).Hours() / 24)
}

// CoverHost 证书 SAN 是否覆盖 host（DNS 通配符与精确 IP）。
func CoverHost(cert *x509.Certificate, host string) bool {
	host = strings.TrimSpace(host)
	if cert == nil || host == "" {
		return false
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if ip := net.ParseIP(host); ip != nil {
		for _, certIP := range cert.IPAddresses {
			if ip.Equal(certIP) {
				return true
			}
		}
		return false
	}
	for _, dn := range cert.DNSNames {
		if matchDNS(dn, host) {
			return true
		}
	}
	return cert.Subject.CommonName != "" && matchDNS(cert.Subject.CommonName, host)
}

func matchDNS(pattern, host string) bool {
	if !strings.Contains(pattern, "*") {
		return strings.EqualFold(pattern, host)
	}
	if !strings.HasPrefix(pattern, "*.") {
		return false
	}
	suffix := pattern[1:]
	if !strings.HasSuffix(host, suffix) {
		return false
	}
	label := host[:len(host)-len(suffix)]
	return label != "" && !strings.Contains(label, ".")
}

func encodeCert(cert *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

func encodeCerts(certs []*x509.Certificate) []byte {
	if len(certs) == 0 {
		return nil
	}
	var buf bytes.Buffer
	for _, c := range certs {
		buf.Write(encodeCert(c))
	}
	return buf.Bytes()
}

// ---------- 自签生成 ----------

// GenerateOptions 自签参数
type GenerateOptions struct {
	Purpose      string   `json:"-"`
	CommonName   string   `json:"common_name"`
	SANs         []string `json:"sans"`
	Organization string   `json:"organization"`
	Days         int      `json:"days"`
	KeyType      string   `json:"key_type"`
	IsCA         bool     `json:"is_ca"`
}

// Generate 生成自签证书（仅 ca / https；server-auth 需外部 CA 签发）。
// 返回值不落库，由调用方确认后再 PUT。
func Generate(purpose string, opt GenerateOptions) (*Material, []Issue, []string, error) {
	if purpose != PurposeCA && purpose != PurposeHTTPS {
		return nil, []Issue{{Field: "purpose", Code: CodePurposeInvalid, Message: "仅 ca 与 https 支持服务端自签"}}, nil, nil
	}
	cn := strings.TrimSpace(opt.CommonName)
	if cn == "" {
		cn = "frps-helper-cert"
	}
	days := opt.Days
	if days == 0 {
		days = 365
	}
	if days < 1 || days > 3650 {
		return nil, []Issue{{Field: "days", Code: CodePayloadInvalid, Message: "days 必须在 1-3650 之间"}}, nil, nil
	}
	if purpose == PurposeCA && !opt.IsCA {
		opt.IsCA = true
	}

	var signer crypto.Signer
	var err error
	switch strings.ToLower(strings.TrimSpace(opt.KeyType)) {
	case "":
		if purpose == PurposeHTTPS {
			signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		} else {
			signer, err = rsa.GenerateKey(rand.Reader, 2048)
		}
	case "rsa-2048":
		signer, err = rsa.GenerateKey(rand.Reader, 2048)
	case "rsa-3072":
		signer, err = rsa.GenerateKey(rand.Reader, 3072)
	case "rsa-4096":
		signer, err = rsa.GenerateKey(rand.Reader, 4096)
	case "ecdsa-p256":
		signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ecdsa-p384":
		signer, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	default:
		return nil, []Issue{{Field: "key_type", Code: CodeKeyAlgoUnsup, Message: "不支持 key_type: " + opt.KeyType}}, nil, nil
	}
	if err != nil {
		return nil, nil, nil, fmt.Errorf("generate key: %w", err)
	}
	if purpose == PurposeCA {
		if _, ok := signer.Public().(*rsa.PublicKey); !ok {
			return nil, []Issue{{Field: "key_type", Code: CodeKeyAlgoUnsup, Message: "ca 槽位必须使用 RSA 密钥"}}, nil, nil
		}
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("generate serial: %w", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Duration(days) * 24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  opt.IsCA,
	}
	if org := strings.TrimSpace(opt.Organization); org != "" {
		tmpl.Subject.Organization = []string{org}
	}

	var sans []string
	for _, s := range opt.SANs {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		sans = append(sans, s)
	}
	if len(sans) == 0 && purpose == PurposeHTTPS {
		sans = []string{"localhost", "127.0.0.1", "::1"}
	}
	for _, s := range sans {
		if ip := net.ParseIP(s); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, s)
		}
	}

	if opt.IsCA {
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature
	} else {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	}

	parent := tmpl
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, signer.Public(), signer)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("create certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse generated certificate: %w", err)
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("marshal private key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	certPEM := encodeCert(leaf)
	keyType, keyBits := keyInfo(signer)
	mat := &Material{
		CertPEM: certPEM,
		KeyPEM:  keyPEM,
		Certs:   []*x509.Certificate{leaf},
		Leaf:    leaf,
		Signer:  signer,
		Meta: Meta{
			Subject:           leaf.Subject.String(),
			Issuer:            leaf.Issuer.String(),
			Serial:            serialHex(leaf.SerialNumber),
			KeyType:           keyType,
			KeyBits:           keyBits,
			NotBefore:         leaf.NotBefore,
			NotAfter:          leaf.NotAfter,
			SANs:              SANs(leaf),
			FingerprintSHA256: Fingerprint(leaf),
			SPKISHA256:        SPKI(leaf),
		},
	}

	// 用同一套规则自检，确保生成结果可被 PUT 接受（告警由 Validate 统一产出，避免重复）
	warnings := []string{}
	res := Validate(purpose, string(certPEM), "", string(keyPEM), Options{})
	if !res.Valid() {
		return nil, res.Issues, append(warnings, res.Warnings...), nil
	}
	warnings = append(warnings, res.Warnings...)
	mat = res.Material
	mat.KeyPEM = keyPEM
	return mat, nil, warnings, nil
}
