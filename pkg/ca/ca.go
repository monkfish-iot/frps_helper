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

package ca

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"frps_helper/pkg/logger"
)

const defaultCADir = "ca"

const (
	keyFile  = "ca_key.pem"
	certFile = "ca_cert.pem"
)

// Service 全局证书服务，加载 ca 目录下的 RSA 密钥对。
// 双向认证模式（方案 D 公钥钉扎）下额外加载服务器证书链与私钥。
//
// 所有字段由 mu 保护，支持运行时热替换（证书管理接口调用 SetLocalCA /
// SetServerAuth），读取方每次加锁取值，避免出现「库里有新证书、进程仍用旧证书」。
type Service struct {
	mu         sync.RWMutex
	privateKey *rsa.PrivateKey
	publicKey  *rsa.PublicKey
	certPEM    []byte
	keyPEM     []byte
	// previousKey CA 轮换后保留的旧私钥，Decrypt 失败时兜底解密存量设备密码
	previousKey *rsa.PrivateKey

	// 双向认证（mutual_auth=true 时加载）
	serverPrivateKey *rsa.PrivateKey // 服务器私钥（签名 join/status/auth 响应）
	serverCertChain  []byte          // 服务器证书链 PEM（叶子+工厂CA，join 响应下发给设备）
	serverKeyPEM     []byte
}

var (
	instance *Service
	once     sync.Once
)

// Init 初始化证书服务，dir 为空时使用默认目录 ca/。
func Init(dir string) error {
	var initErr error
	once.Do(func() {
		instance, initErr = loadFromDir(dir)
		if initErr != nil {
			logger.Errorf("[CA] failed to load certificates: %v", initErr)
			return
		}
		logger.Info("[CA] certificate service initialized")
	})
	return initErr
}

// Bootstrap 确保全局实例存在（即使 ca/ 目录缺失）。
// 证书管理接口可用数据库记录补全材料，因此不再要求文件必须存在。
func Bootstrap() *Service {
	if instance == nil {
		instance = &Service{}
	}
	return instance
}

func Get() *Service {
	return instance
}

// LoadLocalCAFromFiles 从目录重新加载本地 CA 材料（删除数据库覆盖后的文件回退）。
func LoadLocalCAFromFiles(dir string) error {
	svc, err := loadFromDir(dir)
	if err != nil {
		return err
	}
	return Bootstrap().SetLocalCA(svc.certPEM, svc.keyPEM, nil)
}

// LoadServerAuthFromFiles 从文件重新加载双向认证服务器证书链与私钥。
func LoadServerAuthFromFiles(certPath, keyPath string) error {
	return InitMutualAuth(certPath, keyPath)
}

// HasLocalCA 是否已加载本地 CA 密钥对（加密/解密/签名可用）。
func (s *Service) HasLocalCA() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.privateKey != nil
}

// HasServerAuth 是否已加载双向认证服务器私钥与证书链。
func (s *Service) HasServerAuth() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.serverPrivateKey != nil && len(s.serverCertChain) > 0
}

// SetLocalCA 运行时替换本地 CA 材料（可带旧私钥用于解密兜底）。
func (s *Service) SetLocalCA(certPEM, keyPEM, previousKeyPEM []byte) error {
	priv, err := parsePrivateKey(keyPEM)
	if err != nil {
		return fmt.Errorf("parse CA private key: %w", err)
	}
	pub, err := extractPublicKey(certPEM)
	if err != nil {
		return fmt.Errorf("parse CA certificate: %w", err)
	}
	var prev *rsa.PrivateKey
	if len(previousKeyPEM) > 0 {
		prev, err = parsePrivateKey(previousKeyPEM)
		if err != nil {
			return fmt.Errorf("parse previous CA private key: %w", err)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.privateKey = priv
	s.publicKey = pub
	s.certPEM = certPEM
	s.keyPEM = keyPEM
	s.previousKey = prev
	return nil
}

// SetPreviousCA 设置/清除旧 CA 私钥（用于解密存量设备密码）。
func (s *Service) SetPreviousCA(previousKeyPEM []byte) error {
	var prev *rsa.PrivateKey
	if len(previousKeyPEM) > 0 {
		key, err := parsePrivateKey(previousKeyPEM)
		if err != nil {
			return fmt.Errorf("parse previous CA private key: %w", err)
		}
		prev = key
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.previousKey = prev
	return nil
}

// HasPreviousCA 是否保留了旧 CA 私钥。
func (s *Service) HasPreviousCA() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.previousKey != nil
}

// GetLocalKeyPEM 返回当前 CA 私钥 PEM 副本（CA 轮换备份用）。
func (s *Service) GetLocalKeyPEM() []byte {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]byte{}, s.keyPEM...)
}

// SetServerAuth 运行时替换双向认证服务器证书链与私钥。
func (s *Service) SetServerAuth(certChainPEM, keyPEM []byte) error {
	priv, err := parsePrivateKey(keyPEM)
	if err != nil {
		return fmt.Errorf("parse server private key: %w", err)
	}
	if block, _ := pem.Decode(certChainPEM); block == nil || block.Type != "CERTIFICATE" {
		return errors.New("server cert chain PEM has no CERTIFICATE block")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.serverPrivateKey = priv
	s.serverCertChain = certChainPEM
	s.serverKeyPEM = keyPEM
	return nil
}

// GetServerKeyPEM 返回服务器私钥 PEM 副本。
func (s *Service) GetServerKeyPEM() []byte {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]byte{}, s.serverKeyPEM...)
}

// InitMutualAuth 初始化双向认证所需的证书材料（方案 D 公钥钉扎）。
// 设备无证书，服务器不持有根 CA 证书；仅需：
// serverCertPath: 服务器证书链 PEM（叶子+工厂CA，join 响应下发给设备验证）
// serverKeyPath: 服务器私钥 PEM（签名 join/status/auth 响应）
func InitMutualAuth(serverCertPath, serverKeyPath string) error {
	serverKeyData, err := os.ReadFile(serverKeyPath)
	if err != nil {
		return fmt.Errorf("read server key %s: %w", serverKeyPath, err)
	}
	serverCertPEM, err := os.ReadFile(serverCertPath)
	if err != nil {
		return fmt.Errorf("read server cert chain %s: %w", serverCertPath, err)
	}

	// 服务器仍需本地密码加密密钥对（ca/ca_key.pem + ca/ca_cert.pem），
	// 用于设备密码的静态加密（Encrypt/Decrypt）。缺失时 ca.Init 失败、instance 为 nil，
	// 必须返回清晰错误而非解引用空指针。
	if instance == nil {
		return errors.New("base CA service not initialized: ca/ca_key.pem and ca/ca_cert.pem are required (see ca/readme.txt)")
	}

	if err := instance.SetServerAuth(serverCertPEM, serverKeyData); err != nil {
		return fmt.Errorf("load mutual auth materials: %w", err)
	}
	logger.Info("[CA] mutual auth materials loaded (server cert chain + server key)")
	return nil
}

func loadFromDir(dir string) (*Service, error) {
	if dir == "" {
		dir = defaultCADir
	}

	keyPath := filepath.Join(dir, keyFile)
	certPath := filepath.Join(dir, certFile)

	keyData, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("read private key %s: %w", keyPath, err)
	}
	privKey, err := parsePrivateKey(keyData)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}

	certData, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("read certificate %s: %w", certPath, err)
	}

	pubKey, err := extractPublicKey(certData)
	if err != nil {
		logger.Warnf("[CA] extract public key from cert failed, fallback to private key: %v", err)
		pubKey = &privKey.PublicKey
	}

	return &Service{
		privateKey: privKey,
		publicKey:  pubKey,
		certPEM:    certData,
		keyPEM:     keyData,
	}, nil
}

func parsePrivateKey(data []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("failed to decode PEM block from private key")
	}

	switch block.Type {
	case "RSA PRIVATE KEY":
		return x509.ParsePKCS1PrivateKey(block.Bytes)
	case "PRIVATE KEY":
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		rsaKey, ok := key.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("PKCS#8 key is not RSA")
		}
		return rsaKey, nil
	default:
		return nil, fmt.Errorf("unsupported private key type: %s", block.Type)
	}
}

func extractPublicKey(certData []byte) (*rsa.PublicKey, error) {
	block, _ := pem.Decode(certData)
	if block == nil {
		return nil, errors.New("failed to decode PEM block from certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}
	pubKey, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("certificate public key is not RSA")
	}
	return pubKey, nil
}

func (s *Service) GetPublicKeyPEM() []byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]byte{}, s.certPEM...)
}

func (s *Service) GetPublicKey() *rsa.PublicKey {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.publicKey
}

// Sign 用私钥对 content 进行 SHA256 + PKCS1v15 签名，返回 Base64 编码。
func (s *Service) Sign(content []byte) (string, error) {
	s.mu.RLock()
	priv := s.privateKey
	s.mu.RUnlock()
	if priv == nil {
		return "", errors.New("CA private key not loaded")
	}
	hashed := sha256.Sum256(content)
	signature, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, hashed[:])
	if err != nil {
		return "", fmt.Errorf("sign failed: %w", err)
	}
	return base64.StdEncoding.EncodeToString(signature), nil
}

// Decrypt 解密 Base64 编码的 RSA-OAEP(SHA256) 密文。
// CA 轮换后先试当前私钥，失败再试保留的旧私钥（存量设备密码兜底）。
func (s *Service) Decrypt(ciphertextB64 string) ([]byte, error) {
	ciphertext, err := base64.StdEncoding.DecodeString(ciphertextB64)
	if err != nil {
		return nil, fmt.Errorf("base64 decode failed: %w", err)
	}

	s.mu.RLock()
	priv, prev := s.privateKey, s.previousKey
	s.mu.RUnlock()

	if priv == nil && prev == nil {
		return nil, errors.New("CA private key not loaded")
	}

	var lastErr error
	if priv != nil {
		if plaintext, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, priv, ciphertext, nil); err == nil {
			return plaintext, nil
		} else {
			lastErr = err
		}
	}
	if prev != nil {
		if plaintext, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, prev, ciphertext, nil); err == nil {
			return plaintext, nil
		} else {
			lastErr = err
		}
	}
	return nil, fmt.Errorf("RSA decrypt failed: %w", lastErr)
}

// Encrypt 用 CA 公钥以 RSA-OAEP(SHA256) 加密明文，返回 Base64 编码。
// 与 Decrypt 对称，供服务端本地生成需加密存储的机密（如设备默认密码）。
func (s *Service) Encrypt(plaintext []byte) (string, error) {
	s.mu.RLock()
	pub := s.publicKey
	s.mu.RUnlock()
	if pub == nil {
		return "", errors.New("CA public key not loaded")
	}
	ciphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, plaintext, nil)
	if err != nil {
		return "", fmt.Errorf("encrypt failed: %w", err)
	}
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

// ---------- 双向认证方法（方案 D 公钥钉扎） ----------

// ParseDevicePubkey 解析并校验设备公钥 PEM（RSA-2048 SPKI）。
// 方案 D 下设备不出示证书，身份由公钥 + 私钥签名证明；
// 首次 join 钉扎该公钥，后续凭公钥库验签。
func ParseDevicePubkey(pubkeyPEM string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(pubkeyPEM))
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, errors.New("invalid pubkey PEM (expect SPKI \"PUBLIC KEY\" block)")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse SPKI pubkey: %w", err)
	}
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("pubkey is not RSA")
	}
	if rsaPub.N.BitLen() != 2048 {
		return nil, fmt.Errorf("pubkey must be RSA-2048, got %d bits", rsaPub.N.BitLen())
	}
	return rsaPub, nil
}

// GetServerCertChain 返回服务器证书链 PEM（叶子+中间CA），用于 join 响应下发给设备。
func (s *Service) GetServerCertChain() []byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.serverCertChain == nil {
		return nil
	}
	return append([]byte{}, s.serverCertChain...)
}

// SignWithServerKey 用服务器私钥对 content 签名（RSA-SHA256 PKCS#1 v1.5），返回 Base64。
// 若服务器密钥 = CA 根密钥（单层 CA），则与 Sign() 等效。
func (s *Service) SignWithServerKey(content []byte) (string, error) {
	s.mu.RLock()
	priv := s.serverPrivateKey
	s.mu.RUnlock()
	if priv == nil {
		return "", errors.New("server private key not loaded (mutual auth not initialized)")
	}
	hashed := sha256.Sum256(content)
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, hashed[:])
	if err != nil {
		return "", fmt.Errorf("server sign failed: %w", err)
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

// VerifyDeviceSignature 验证设备签名（RSA-SHA256 PKCS#1 v1.5）。
// pubKey: 公钥库中钉扎的设备 RSA 公钥。
// canonical: 签名原文。sigB64: Base64 编码的签名。
func VerifyDeviceSignature(pubKey *rsa.PublicKey, canonical, sigB64 string) error {
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return fmt.Errorf("base64 decode: %w", err)
	}
	hashed := sha256.Sum256([]byte(canonical))
	return rsa.VerifyPKCS1v15(pubKey, crypto.SHA256, hashed[:], sig)
}
