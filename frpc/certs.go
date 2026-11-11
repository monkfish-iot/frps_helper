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

package frpc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"frps_helper/models"
	"frps_helper/pkg/ca"
	"frps_helper/pkg/certmgr"
	"frps_helper/pkg/logger"

	"gorm.io/gorm"
)

// 证书管理业务码（与现有码段不冲突）
const (
	codeNotFound     = -1005 // 槽位或历史版本不存在
	codeCertInvalid  = -1006 // 证书校验失败
	codeCertConflict = -1007 // 版本冲突 / CA 轮换会孤立存量凭证 / 必选槽位不可删
	codeCertTooLarge = -1008 // 内容超过大小限制
)

// keepCertVersions 每槽位保留的历史版本数
const keepCertVersions = 10

// ---------- 运行时状态 ----------

// httpsCertHolder 持有 6999/7443 当前生效的 TLS 证书，支持热替换。
type httpsCertHolder struct {
	v atomic.Value // *tls.Certificate
}

func newHTTPSCertHolder() *httpsCertHolder {
	h := &httpsCertHolder{}
	h.v.Store((*tls.Certificate)(nil))
	return h
}

func (h *httpsCertHolder) set(c *tls.Certificate) { h.v.Store(c) }
func (h *httpsCertHolder) clear()                 { h.v.Store((*tls.Certificate)(nil)) }

func (h *httpsCertHolder) get() *tls.Certificate {
	if c, ok := h.v.Load().(*tls.Certificate); ok {
		return c
	}
	return nil
}

// certState 记录各槽位当前来源（db/file/generated/none），仅用于列表展示。
type certState struct {
	mu      sync.RWMutex
	sources map[string]string
}

func newCertState() *certState {
	return &certState{sources: make(map[string]string)}
}

func (c *certState) setSource(purpose, source string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if source == "" {
		source = "none"
	}
	c.sources[purpose] = source
}

func (c *certState) source(purpose string) string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if s, ok := c.sources[purpose]; ok {
		return s
	}
	return "none"
}

// ---------- 请求/响应类型 ----------

type certPutRequest struct {
	CertPEM       string `json:"cert_pem"`
	ChainPEM      string `json:"chain_pem"`
	KeyPEM        string `json:"key_pem"`
	Comment       string `json:"comment"`
	BackupComment string `json:"backup_comment"`
	ApplyNow      *bool  `json:"apply_now"`
	KeepPrevious  *bool  `json:"keep_previous"`
	Force         bool   `json:"force"`
}

type certRollbackRequest struct {
	Version       int    `json:"version"`
	BackupComment string `json:"backup_comment"`
	ApplyNow      *bool  `json:"apply_now"`
	Force         bool   `json:"force"`
}

type certRestoreRequest struct {
	BackupComment string `json:"backup_comment"`
	ApplyNow      *bool  `json:"apply_now"`
	Force         bool   `json:"force"`
}

func boolOr(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

// tlsConfig 返回 6999/7443 共用的 TLS 配置。
// 证书经 httpsCertHolder 热替换，ListenAndServeTLS("", "") 走 GetCertificate 取当前材料。
func (s *Server) tlsConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			if c := s.httpsCert.get(); c != nil {
				return c, nil
			}
			return nil, errors.New("tls certificate not loaded (configure purpose=https)")
		},
	}
}

// ---------- 启动加载 ----------

// initCertificates 从数据库加载三个槽位并热生效；未命中时保持文件/自签行为。
// 校验失败时 ca/server-auth fail-closed（与启动现状一致），https 回退文件/自签。
func (s *Server) initCertificates() error {
	caSvc := ca.Bootstrap()

	for _, purpose := range certmgr.PublicPurposes {
		row, err := s.getCertRow(purpose)
		if err != nil {
			return fmt.Errorf("load %s certificate from db: %w", purpose, err)
		}
		if row == nil {
			continue
		}
		res := certmgr.Validate(purpose, row.CertPEM, row.ChainPEM, row.KeyPEM,
			certmgr.Options{Host: s.config.XfrpcServerAddr})
		if !res.Valid() {
			msg := issueSummary(res.Issues)
			logger.Errorf("[CERT] stored certificate invalid: purpose=%s version=%d err=%s", purpose, row.Version, msg)
			s.markCertFailed(purpose, msg)
			if s.certRequired(purpose) {
				return fmt.Errorf("stored %s certificate invalid: %s", purpose, msg)
			}
			continue
		}
		if err := s.applyCertMaterial(purpose, res.Material); err != nil {
			logger.Errorf("[CERT] apply stored certificate failed: purpose=%s err=%v", purpose, err)
			s.markCertFailed(purpose, err.Error())
			if s.certRequired(purpose) {
				return fmt.Errorf("apply stored %s certificate: %w", purpose, err)
			}
			continue
		}
		s.certState.setSource(purpose, "db")
		logger.Infof("[CERT] loaded certificate from db: purpose=%s version=%d subject=%q not_after=%s",
			purpose, row.Version, res.Material.Meta.Subject, res.Material.Meta.NotAfter.Format(time.RFC3339))
	}

	// DB 无记录的 ca/server-auth 由 ca 服务从配置文件加载（Bootstrap/Init 先行完成），
	// 补记运行时来源，避免列表把正在生效的证书误标为“缺失”。
	if s.certState.source(certmgr.PurposeCA) != "db" {
		if caSvc != nil && caSvc.HasLocalCA() {
			s.certState.setSource(certmgr.PurposeCA, "file")
		} else {
			s.certState.setSource(certmgr.PurposeCA, "none")
		}
	}
	if s.certState.source(certmgr.PurposeServerAuth) != "db" {
		if caSvc != nil && caSvc.HasServerAuth() {
			s.certState.setSource(certmgr.PurposeServerAuth, "file")
		} else {
			s.certState.setSource(certmgr.PurposeServerAuth, "none")
		}
	}

	if s.certState.source(certmgr.PurposeHTTPS) != "db" {
		s.setupHTTPSCertFromFiles()
	} else if s.httpsCert.get() == nil {
		s.setupHTTPSCertFromFiles()
	}

	// 旧 CA 私钥解密兜底
	if row, err := s.getCertRow(certmgr.PurposeCAPrevious); err == nil && row != nil && row.KeyPEM != "" {
		if err := caSvc.SetPreviousCA([]byte(row.KeyPEM)); err != nil {
			logger.Warnf("[CERT] load previous CA key failed: %v", err)
		} else {
			logger.Info("[CERT] previous CA key retained for legacy credential decryption")
		}
	}
	return nil
}

// certRequired 槽位在当前配置下是否必须可用（缺失/损坏时 fail-closed）。
func (s *Server) certRequired(purpose string) bool {
	switch purpose {
	case certmgr.PurposeCA:
		return true
	case certmgr.PurposeServerAuth:
		return s.mutualAuthEnabled()
	}
	return false
}

// setupHTTPSCertFromFiles 用配置文件/自签证书补全 HTTPS 材料（仅当 DB 无 https 记录）。
func (s *Server) setupHTTPSCertFromFiles() {
	if s.httpsCert.get() != nil {
		return
	}
	certFile, keyFile, useTLS, generated := resolveDeviceTLS(s.config)
	if !useTLS {
		s.certState.setSource(certmgr.PurposeHTTPS, "none")
		return
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		logger.Errorf("[CERT] load https certificate failed: cert=%s key=%s err=%v", certFile, keyFile, err)
		s.certState.setSource(certmgr.PurposeHTTPS, "none")
		return
	}
	s.httpsCert.set(&cert)
	source := "file"
	if generated {
		source = "generated"
	}
	s.certState.setSource(certmgr.PurposeHTTPS, source)
}

// applyCertMaterial 把校验通过的材料原子替换到运行时。
func (s *Server) applyCertMaterial(purpose string, mat *certmgr.Material) error {
	switch purpose {
	case certmgr.PurposeCA:
		prev := s.previousCAKeyPEM()
		if err := ca.Get().SetLocalCA(mat.CertPEM, mat.KeyPEM, prev); err != nil {
			return err
		}
	case certmgr.PurposeServerAuth:
		if err := ca.Get().SetServerAuth(mat.FullChainPEM(), mat.KeyPEM); err != nil {
			return err
		}
	case certmgr.PurposeHTTPS:
		cert, err := tls.X509KeyPair(mat.FullChainPEM(), mat.KeyPEM)
		if err != nil {
			return fmt.Errorf("build tls certificate: %w", err)
		}
		s.httpsCert.set(&cert)
	default:
		return fmt.Errorf("unsupported purpose: %s", purpose)
	}
	return nil
}

// ---------- 路由 ----------

// handleCertificates 证书管理接口入口：
//   - /api/v1/certificates                → GET 列表
//   - /api/v1/certificates/{purpose}     → GET 详情 / PUT 保存 / DELETE 回退
//   - /api/v1/certificates/{purpose}/validate|generate|apply|versions|rollback
//   - /api/v1/certificates/ca/previous   → DELETE 清除旧 CA 私钥
func (s *Server) handleCertificates(w http.ResponseWriter, r *http.Request) {
	path := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/certificates"), "/")
	if path == "" {
		if r.Method != http.MethodGet {
			s.writeDeviceResp(w, codeBadParam, "method not allowed", nil)
			return
		}
		s.handleCertList(w)
		return
	}

	parts := strings.Split(path, "/")
	// 备份列表/删除/恢复：/backups、/backups/{id}、/backups/{id}/restore
	if parts[0] == "backups" {
		s.handleCertBackupRoute(w, r, parts[1:])
		return
	}

	purpose := parts[0]
	sub := ""
	if len(parts) > 1 {
		sub = parts[1]
	}
	if len(parts) > 2 {
		s.writeDeviceResp(w, codeBadParam, "invalid path", nil)
		return
	}

	// CA 旧私钥兜底材料（内部槽位，只允许 DELETE）
	if purpose == certmgr.PurposeCAPrevious {
		if sub == "" {
			s.writeDeviceResp(w, codeBadParam, "use DELETE /api/v1/certificates/ca/previous", nil)
			return
		}
	}

	if purpose != certmgr.PurposeCAPrevious && !isPublicPurpose(purpose) {
		s.writeDeviceResp(w, codeBadParam, "invalid purpose (ca|server-auth|https)", nil)
		return
	}

	switch sub {
	case "":
		switch r.Method {
		case http.MethodGet:
			s.handleCertDetail(w, r, purpose)
		case http.MethodPut:
			s.handleCertPut(w, r, purpose)
		case http.MethodDelete:
			s.handleCertDelete(w, r, purpose)
		default:
			s.writeDeviceResp(w, codeBadParam, "method not allowed", nil)
		}
	case "previous":
		if purpose != certmgr.PurposeCA {
			s.writeDeviceResp(w, codeBadParam, "previous only applies to ca", nil)
			return
		}
		if r.Method != http.MethodDelete {
			s.writeDeviceResp(w, codeBadParam, "method not allowed", nil)
			return
		}
		s.handleClearPreviousCA(w, r)
	case "validate":
		if r.Method != http.MethodPost {
			s.writeDeviceResp(w, codeBadParam, "method not allowed", nil)
			return
		}
		s.handleCertValidate(w, r, purpose)
	case "generate":
		if r.Method != http.MethodPost {
			s.writeDeviceResp(w, codeBadParam, "method not allowed", nil)
			return
		}
		s.handleCertGenerate(w, r, purpose)
	case "apply":
		if r.Method != http.MethodPost {
			s.writeDeviceResp(w, codeBadParam, "method not allowed", nil)
			return
		}
		s.handleCertApply(w, r, purpose)
	case "versions":
		if r.Method != http.MethodGet {
			s.writeDeviceResp(w, codeBadParam, "method not allowed", nil)
			return
		}
		s.handleCertVersions(w, r, purpose)
	case "rollback":
		if r.Method != http.MethodPost {
			s.writeDeviceResp(w, codeBadParam, "method not allowed", nil)
			return
		}
		s.handleCertRollback(w, r, purpose)
	default:
		s.writeDeviceResp(w, codeBadParam, "invalid path", nil)
	}
}

func isPublicPurpose(p string) bool {
	for _, v := range certmgr.PublicPurposes {
		if v == p {
			return true
		}
	}
	return false
}

// ---------- 列表 ----------

func (s *Server) handleCertList(w http.ResponseWriter) {
	items := make([]map[string]interface{}, 0, len(certmgr.PublicPurposes))
	for _, purpose := range certmgr.PublicPurposes {
		items = append(items, s.certListItem(purpose))
	}
	s.writeDeviceResp(w, codeOK, "ok", map[string]interface{}{"items": items})
}

func (s *Server) certListItem(purpose string) map[string]interface{} {
	required := purpose == certmgr.PurposeCA || (purpose == certmgr.PurposeServerAuth && s.mutualAuthEnabled())

	row, err := s.getCertRow(purpose)
	if err != nil {
		logger.Warnf("[CERT] list %s failed: %v", purpose, err)
	}
	if row != nil {
		leaf := parseLeaf(row.CertPEM)
		item := map[string]interface{}{
			"purpose":    purpose,
			"required":   required,
			"source":     row.Source,
			"version":    row.Version,
			"has_key":    row.KeyPEM != "",
			"status":     row.Status,
			"warnings":   certWarnings(purpose, leaf),
			"last_error": row.LastError,
		}
		if row.AppliedAt != nil {
			item["applied_at"] = row.AppliedAt.Format(time.RFC3339)
		}
		fillMetaFields(item, leaf, row.SANs)
		return item
	}

	// DB 无记录 → 取运行时（文件/自签）
	item := map[string]interface{}{
		"purpose":  purpose,
		"required": required,
		"source":   s.certState.source(purpose),
		"version":  0,
		"status":   "active",
		"warnings": []string{},
	}
	certPEM, _, _, ok := s.runtimeCertMaterial(purpose)
	if !ok {
		item["has_key"] = false
		item["status"] = "missing"
		if required {
			item["warnings"] = certWarnings(purpose, nil)
		}
		return item
	}
	leaf := parseLeaf(string(certPEM))
	item["has_key"] = true
	item["warnings"] = certWarnings(purpose, leaf)
	fillMetaFields(item, leaf, "")
	return item
}

// fillMetaFields 填充证书元数据展示字段。
func fillMetaFields(item map[string]interface{}, leaf *x509.Certificate, sansJSON string) {
	if leaf == nil {
		item["subject"] = ""
		item["issuer"] = ""
		item["serial"] = ""
		item["key_type"] = ""
		item["key_bits"] = 0
		item["not_before"] = ""
		item["not_after"] = ""
		item["days_left"] = 0
		item["sans"] = []string{}
		item["fingerprint_sha256"] = ""
		item["spki_sha256"] = ""
		return
	}
	sans := []string{}
	if sansJSON != "" {
		_ = json.Unmarshal([]byte(sansJSON), &sans)
	}
	if len(sans) == 0 {
		sans = certmgr.SANs(leaf)
	}
	keyType, keyBits := publicKeyInfo(leaf)
	item["subject"] = leaf.Subject.String()
	item["issuer"] = leaf.Issuer.String()
	item["serial"] = serialString(leaf)
	item["key_type"] = keyType
	item["key_bits"] = keyBits
	item["not_before"] = leaf.NotBefore.Format(time.RFC3339)
	item["not_after"] = leaf.NotAfter.Format(time.RFC3339)
	item["days_left"] = certmgr.DaysLeft(leaf, time.Now())
	item["sans"] = sans
	item["fingerprint_sha256"] = certmgr.Fingerprint(leaf)
	item["spki_sha256"] = certmgr.SPKI(leaf)
}

func certWarnings(purpose string, leaf *x509.Certificate) []string {
	warnings := []string{}
	if leaf == nil {
		if purpose == certmgr.PurposeCA || purpose == certmgr.PurposeServerAuth {
			warnings = append(warnings, "certificate_missing")
		}
		return warnings
	}
	if days := certmgr.DaysLeft(leaf, time.Now()); days >= 0 && days <= 30 {
		warnings = append(warnings, certmgr.WarnExpiringSoon)
	}
	if days := certmgr.DaysLeft(leaf, time.Now()); days < 0 {
		warnings = append(warnings, certmgr.CodeCertExpired)
	}
	if purpose == certmgr.PurposeHTTPS && leaf.Subject.String() == leaf.Issuer.String() {
		warnings = append(warnings, certmgr.WarnSelfSigned)
	}
	return warnings
}

// ---------- 详情 ----------

func (s *Server) handleCertDetail(w http.ResponseWriter, r *http.Request, purpose string) {
	includeKey := r.URL.Query().Get("include") == "key"

	row, err := s.getCertRow(purpose)
	if err != nil {
		logger.Errorf("[CERT] detail %s db error: %v", purpose, err)
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}

	if row != nil {
		body := map[string]interface{}{
			"purpose":   purpose,
			"cert_pem":  row.CertPEM,
			"chain_pem": row.ChainPEM,
			"meta":      rowMetaMap(row),
		}
		if includeKey {
			body["key_pem"] = row.KeyPEM
			logger.Infof("[CERT] private key read: purpose=%s source=db remote=%s", purpose, clientIP(r))
		}
		s.writeDeviceResp(w, codeOK, "ok", body)
		return
	}

	certPEM, chainPEM, keyPEM, ok := s.runtimeCertMaterial(purpose)
	if !ok {
		s.writeDeviceResp(w, codeNotFound, "certificate not found", nil)
		return
	}
	// 文件/自签来源：同样回填可展示的证书元数据（只读，私钥默认不回显）。
	leaf := parseLeaf(string(certPEM))
	meta := map[string]interface{}{
		"source":  s.certState.source(purpose),
		"version": 0,
		"status":  "active",
		"has_key": len(keyPEM) > 0,
	}
	fillMetaFields(meta, leaf, "")
	body := map[string]interface{}{
		"purpose":   purpose,
		"cert_pem":  string(certPEM),
		"chain_pem": string(chainPEM),
		"meta":      meta,
	}
	if includeKey {
		body["key_pem"] = string(keyPEM)
		logger.Infof("[CERT] private key read: purpose=%s source=%s remote=%s",
			purpose, s.certState.source(purpose), clientIP(r))
	}
	s.writeDeviceResp(w, codeOK, "ok", body)
}

// runtimeCertMaterial 返回文件/自签来源的证书材料。
func (s *Server) runtimeCertMaterial(purpose string) (certPEM, chainPEM, keyPEM []byte, ok bool) {
	switch purpose {
	case certmgr.PurposeCA:
		svc := ca.Get()
		if svc == nil || !svc.HasLocalCA() {
			return nil, nil, nil, false
		}
		return svc.GetPublicKeyPEM(), nil, svc.GetLocalKeyPEM(), true
	case certmgr.PurposeServerAuth:
		svc := ca.Get()
		if svc == nil || !svc.HasServerAuth() {
			return nil, nil, nil, false
		}
		chain := svc.GetServerCertChain()
		return firstCertPEM(chain), restCertPEM(chain), svc.GetServerKeyPEM(), true
	case certmgr.PurposeHTTPS:
		c := s.httpsCert.get()
		if c == nil || len(c.Certificate) == 0 {
			return nil, nil, nil, false
		}
		leaf, rest := tlsCertPEMs(c)
		return leaf, rest, signerPEM(c.PrivateKey), true
	}
	return nil, nil, nil, false
}

// ---------- 保存（PUT） ----------

func (s *Server) handleCertPut(w http.ResponseWriter, r *http.Request, purpose string) {
	var req certPutRequest
	if code, msg := s.decodeCertBody(w, r, &req); code != codeOK {
		s.writeDeviceResp(w, code, msg, nil)
		return
	}

	res := certmgr.Validate(purpose, req.CertPEM, req.ChainPEM, req.KeyPEM,
		certmgr.Options{Host: s.config.XfrpcServerAddr})
	if !res.Valid() {
		s.writeDeviceResp(w, codeCertInvalid, "certificate validation failed", map[string]interface{}{
			"errors":   res.Issues,
			"warnings": res.Warnings,
		})
		return
	}

	applyNow := boolOr(req.ApplyNow, true)
	keepPrevious := boolOr(req.KeepPrevious, true)

	body, code, msg := s.persistAndApply(purpose, res.Material, strings.TrimSpace(req.Comment),
		applyNow, keepPrevious, req.Force, "put", req.BackupComment)
	s.writeDeviceResp(w, code, msg, body)
}

func (s *Server) handleCertValidate(w http.ResponseWriter, r *http.Request, purpose string) {
	var req certPutRequest
	if code, msg := s.decodeCertBody(w, r, &req); code != codeOK {
		s.writeDeviceResp(w, code, msg, nil)
		return
	}
	res := certmgr.Validate(purpose, req.CertPEM, req.ChainPEM, req.KeyPEM,
		certmgr.Options{Host: s.config.XfrpcServerAddr})
	body := map[string]interface{}{
		"valid":    res.Valid(),
		"errors":   res.Issues,
		"warnings": res.Warnings,
	}
	if res.Material != nil {
		body["parsed"] = metaMap(res.Material.Meta)
	}
	if !res.Valid() {
		s.writeDeviceResp(w, codeCertInvalid, "certificate validation failed", body)
		return
	}
	s.writeDeviceResp(w, codeOK, "ok", body)
}

// persistAndApply 落库并（可选）热生效。返回 (响应 body, 业务码, msg)。
// trigger/backupComment 用于在内容实际变更前生成备份快照。
func (s *Server) persistAndApply(purpose string, mat *certmgr.Material, comment string,
	applyNow, keepPrevious, force bool, trigger, backupComment string) (map[string]interface{}, int, string) {

	existing, err := s.getCertRow(purpose)
	if err != nil {
		logger.Errorf("[CERT] put %s db error: %v", purpose, err)
		return nil, codeInternal, "internal error"
	}
	changed := true
	if existing != nil &&
		existing.FingerprintSHA256 == mat.Meta.FingerprintSHA256 &&
		strings.TrimSpace(existing.KeyPEM) == strings.TrimSpace(string(mat.KeyPEM)) {
		changed = false
	}

	affectedCreds := 0
	if purpose == certmgr.PurposeCA {
		affectedCreds = s.countEncryptedCredentials()
		if !keepPrevious && affectedCreds > 0 && !force {
			return map[string]interface{}{
				"affected_credentials": affectedCreds,
			}, codeCertConflict, "ca rotation would orphan encrypted device passwords (require force=true)"
		}
		if changed {
			// 轮换/清除旧 CA 私钥前同样先备份该内部槽位。
			if _, berr := s.createCertBackup(certmgr.PurposeCAPrevious, trigger, backupComment); berr != nil {
				logger.Errorf("[CERT] backup previous CA before %s failed: %v", trigger, berr)
				return nil, codeInternal, "create certificate backup failed"
			}
			if keepPrevious {
				s.savePreviousCA(ca.Get().GetPublicKeyPEM(), ca.Get().GetLocalKeyPEM())
			} else {
				if err := s.deletePreviousCA(); err != nil {
					logger.Warnf("[CERT] delete previous CA row failed: %v", err)
				}
				_ = ca.Get().SetPreviousCA(nil)
			}
		}
	}

	// 内容实际变更前归档当前材料；备份失败则放弃本次修改（保证“改前必有备份”）。
	if changed {
		if _, berr := s.createCertBackup(purpose, trigger, backupComment); berr != nil {
			logger.Errorf("[CERT] backup before %s failed: purpose=%s err=%v", trigger, purpose, berr)
			return nil, codeInternal, "create certificate backup failed"
		}
	}

	row, _, err := s.saveCert(purpose, mat, comment)
	if err != nil {
		logger.Errorf("[CERT] save %s failed: %v", purpose, err)
		return nil, codeInternal, "internal error"
	}

	applied := false
	if applyNow {
		if err := s.applyCertMaterial(purpose, mat); err != nil {
			logger.Errorf("[CERT] apply %s failed: %v", purpose, err)
			s.markCertFailed(purpose, err.Error())
			return map[string]interface{}{
				"version":    row.Version,
				"last_error": err.Error(),
			}, codeCertInvalid, "certificate apply failed"
		}
		s.markCertApplied(purpose)
		s.certState.setSource(purpose, "db")
		applied = true
	}

	warnings := []string{}
	if purpose == certmgr.PurposeCA && changed && keepPrevious && affectedCreds > 0 {
		warnings = append(warnings, certmgr.WarnPreviousCARetain)
	}

	return map[string]interface{}{
		"purpose":  purpose,
		"version":  row.Version,
		"changed":  changed,
		"applied":  applied,
		"meta":     metaMap(mat.Meta),
		"warnings": warnings,
	}, codeOK, "ok"
}

// saveCert 写入当前版本并归档旧内容；内容相同视为幂等。
func (s *Server) saveCert(purpose string, mat *certmgr.Material, comment string) (*models.Certificate, bool, error) {
	s.certMu.Lock()
	defer s.certMu.Unlock()

	existing, err := s.getCertRow(purpose)
	if err != nil {
		return nil, false, err
	}
	if existing != nil &&
		existing.FingerprintSHA256 == mat.Meta.FingerprintSHA256 &&
		strings.TrimSpace(existing.KeyPEM) == strings.TrimSpace(string(mat.KeyPEM)) {
		return existing, false, nil
	}

	if existing != nil {
		ver := &models.CertificateVersion{
			Purpose:           purpose,
			Version:           existing.Version,
			CertPEM:           existing.CertPEM,
			ChainPEM:          existing.ChainPEM,
			KeyPEM:            existing.KeyPEM,
			FingerprintSHA256: existing.FingerprintSHA256,
			Comment:           existing.Comment,
		}
		if err := s.db.Create(ver).Error; err != nil {
			return nil, false, fmt.Errorf("archive version: %w", err)
		}
	}

	sansJSON, _ := json.Marshal(mat.Meta.SANs)

	row := &models.Certificate{
		Purpose:           purpose,
		CertPEM:           string(mat.CertPEM),
		ChainPEM:          strings.TrimSpace(string(mat.ChainPEM)),
		KeyPEM:            string(mat.KeyPEM),
		Source:            "db",
		Version:           1,
		Subject:           mat.Meta.Subject,
		Issuer:            mat.Meta.Issuer,
		Serial:            mat.Meta.Serial,
		KeyType:           mat.Meta.KeyType,
		KeyBits:           mat.Meta.KeyBits,
		NotBefore:         mat.Meta.NotBefore,
		NotAfter:          mat.Meta.NotAfter,
		SANs:              string(sansJSON),
		FingerprintSHA256: mat.Meta.FingerprintSHA256,
		SPKISHA256:        mat.Meta.SPKISHA256,
		Status:            "unapplied",
		Comment:           comment,
	}

	if existing == nil {
		if err := s.db.Create(row).Error; err != nil {
			return nil, false, err
		}
	} else {
		row.Version = existing.Version + 1
		row.ID = existing.ID
		updates := map[string]interface{}{
			"cert_pem":           row.CertPEM,
			"chain_pem":          row.ChainPEM,
			"key_pem":            row.KeyPEM,
			"source":             row.Source,
			"version":            row.Version,
			"subject":            row.Subject,
			"issuer":             row.Issuer,
			"serial":             row.Serial,
			"key_type":           row.KeyType,
			"key_bits":           row.KeyBits,
			"not_before":         row.NotBefore,
			"not_after":          row.NotAfter,
			"sans":               row.SANs,
			"fingerprint_sha256": row.FingerprintSHA256,
			"spki_sha256":        row.SPKISHA256,
			"status":             row.Status,
			"last_error":         "",
			"comment":            row.Comment,
			"applied_at":         nil,
		}
		if err := s.db.Model(&models.Certificate{}).Where("id = ?", existing.ID).Updates(updates).Error; err != nil {
			return nil, false, err
		}
	}

	if err := s.trimCertVersions(purpose); err != nil {
		logger.Warnf("[CERT] trim versions failed: purpose=%s err=%v", purpose, err)
	}
	return row, true, nil
}

func (s *Server) trimCertVersions(purpose string) error {
	var ids []uint
	if err := s.db.Model(&models.CertificateVersion{}).
		Where("purpose = ?", purpose).
		Order("id DESC").Offset(keepCertVersions).
		Pluck("id", &ids).Error; err != nil {
		return err
	}
	if len(ids) == 0 {
		return nil
	}
	return s.db.Delete(&models.CertificateVersion{}, ids).Error
}

// ---------- 应用 / 回滚 / 版本 ----------

func (s *Server) handleCertApply(w http.ResponseWriter, r *http.Request, purpose string) {
	row, err := s.getCertRow(purpose)
	if err != nil {
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}
	if row == nil {
		s.writeDeviceResp(w, codeNotFound, "certificate not found", nil)
		return
	}
	res := certmgr.Validate(purpose, row.CertPEM, row.ChainPEM, row.KeyPEM,
		certmgr.Options{Host: s.config.XfrpcServerAddr})
	if !res.Valid() {
		msg := issueSummary(res.Issues)
		s.markCertFailed(purpose, msg)
		s.writeDeviceResp(w, codeCertInvalid, "certificate validation failed", map[string]interface{}{
			"errors": res.Issues,
		})
		return
	}
	if err := s.applyCertMaterial(purpose, res.Material); err != nil {
		logger.Errorf("[CERT] apply %s failed: %v", purpose, err)
		s.markCertFailed(purpose, err.Error())
		s.writeDeviceResp(w, codeCertInvalid, "certificate apply failed",
			map[string]interface{}{"last_error": err.Error()})
		return
	}
	s.markCertApplied(purpose)
	s.certState.setSource(purpose, "db")
	logger.Infof("[CERT] applied stored certificate: purpose=%s version=%d", purpose, row.Version)
	s.writeDeviceResp(w, codeOK, "ok", map[string]interface{}{
		"purpose": purpose,
		"version": row.Version,
		"applied": true,
	})
}

func (s *Server) handleCertVersions(w http.ResponseWriter, r *http.Request, purpose string) {
	q := r.URL.Query()
	page, _ := strconv.Atoi(q.Get("page"))
	if page <= 0 {
		page = 1
	}
	pageSize, _ := strconv.Atoi(q.Get("page_size"))
	if pageSize <= 0 {
		pageSize = defaultPageSize
	}
	if pageSize > maxPageSize {
		pageSize = maxPageSize
	}
	includeKey := q.Get("include") == "key"

	var total int64
	if err := s.db.Model(&models.CertificateVersion{}).
		Where("purpose = ?", purpose).Count(&total).Error; err != nil {
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}
	var rows []models.CertificateVersion
	if err := s.db.Where("purpose = ?", purpose).
		Order("id DESC").
		Offset((page - 1) * pageSize).Limit(pageSize).
		Find(&rows).Error; err != nil {
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}

	items := make([]map[string]interface{}, 0, len(rows))
	for _, row := range rows {
		item := map[string]interface{}{
			"version":            row.Version,
			"fingerprint_sha256": row.FingerprintSHA256,
			"comment":            row.Comment,
			"created_at":         row.CreatedAt.Format(time.RFC3339),
			"has_key":            row.KeyPEM != "",
		}
		if leaf := parseLeaf(row.CertPEM); leaf != nil {
			item["subject"] = leaf.Subject.String()
			item["not_after"] = leaf.NotAfter.Format(time.RFC3339)
		}
		if includeKey {
			item["key_pem"] = row.KeyPEM
		}
		items = append(items, item)
	}
	if includeKey {
		logger.Infof("[CERT] private keys read from versions: purpose=%s remote=%s", purpose, clientIP(r))
	}

	s.writeDeviceResp(w, codeOK, "ok", map[string]interface{}{
		"total":     total,
		"page":      page,
		"page_size": pageSize,
		"items":     items,
	})
}

func (s *Server) handleCertRollback(w http.ResponseWriter, r *http.Request, purpose string) {
	var req certRollbackRequest
	if code, msg := s.decodeCertBody(w, r, &req); code != codeOK {
		s.writeDeviceResp(w, code, msg, nil)
		return
	}
	if req.Version <= 0 {
		s.writeDeviceResp(w, codeBadParam, "version is required", nil)
		return
	}

	var ver models.CertificateVersion
	err := s.db.Where("purpose = ? AND version = ?", purpose, req.Version).First(&ver).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		s.writeDeviceResp(w, codeNotFound, "certificate version not found", nil)
		return
	}
	if err != nil {
		logger.Errorf("[CERT] rollback query failed: purpose=%s version=%d err=%v", purpose, req.Version, err)
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}

	res := certmgr.Validate(purpose, ver.CertPEM, ver.ChainPEM, ver.KeyPEM,
		certmgr.Options{Host: s.config.XfrpcServerAddr})
	if !res.Valid() {
		s.writeDeviceResp(w, codeCertInvalid, "archived certificate is no longer valid", map[string]interface{}{
			"errors":   res.Issues,
			"warnings": res.Warnings,
		})
		return
	}

	applyNow := boolOr(req.ApplyNow, true)
	comment := strings.TrimSpace(ver.Comment)
	if comment == "" {
		comment = fmt.Sprintf("rollback to version %d", req.Version)
	}
	body, code, msg := s.persistAndApply(purpose, res.Material, comment, applyNow, true, req.Force,
		"rollback", req.BackupComment)
	s.writeDeviceResp(w, code, msg, body)
}

// ---------- 删除 ----------

func (s *Server) handleCertDelete(w http.ResponseWriter, r *http.Request, purpose string) {
	force := r.URL.Query().Get("force") == "1" || r.URL.Query().Get("force") == "true"
	backupComment := r.URL.Query().Get("backup_comment")

	row, err := s.getCertRow(purpose)
	if err != nil {
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}
	if row == nil {
		s.writeDeviceResp(w, codeNotFound, "certificate not found", nil)
		return
	}

	// 删除前检查回退材料是否可用（fail-closed 语义）
	switch purpose {
	case certmgr.PurposeCA:
		affected := s.countEncryptedCredentials()
		hasPrev := s.hasPreviousCARow()
		if !fileExists("ca/ca_key.pem") || !fileExists("ca/ca_cert.pem") {
			s.writeDeviceResp(w, codeCertConflict, "no fallback CA files (ca/ca_key.pem, ca/ca_cert.pem)", nil)
			return
		}
		if affected > 0 && !hasPrev && !force {
			s.writeDeviceResp(w, codeCertConflict,
				"deleting ca without previous key would orphan encrypted device passwords (require force=1)",
				map[string]interface{}{"affected_credentials": affected})
			return
		}
	case certmgr.PurposeServerAuth:
		cert := strings.TrimSpace(s.config.ServerCertFile)
		key := strings.TrimSpace(s.config.ServerKeyFile)
		if s.mutualAuthEnabled() && !(fileExists(cert) && fileExists(key)) && !force {
			s.writeDeviceResp(w, codeCertConflict,
				"mutual_auth requires a valid server-auth certificate; no fallback files found",
				nil)
			return
		}
	}

	// 删除前归档当前材料；备份失败则放弃删除。
	if _, berr := s.createCertBackup(purpose, "delete", backupComment); berr != nil {
		logger.Errorf("[CERT] backup before delete failed: purpose=%s err=%v", purpose, berr)
		s.writeDeviceResp(w, codeInternal, "create certificate backup failed", nil)
		return
	}

	if err := s.db.Where("purpose = ?", purpose).Delete(&models.Certificate{}).Error; err != nil {
		logger.Errorf("[CERT] delete %s failed: %v", purpose, err)
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}
	logger.Infof("[CERT] deleted db certificate: purpose=%s version=%d remote=%s", purpose, row.Version, clientIP(r))

	// 回退到文件 / 自签 / fail-closed
	fallbackErr := s.fallbackToFiles(purpose)
	status := "active"
	source := s.certState.source(purpose)
	if fallbackErr != nil {
		logger.Warnf("[CERT] fallback after delete failed: purpose=%s err=%v", purpose, fallbackErr)
		status = "missing"
		source = "none"
	}

	body := map[string]interface{}{
		"purpose": purpose,
		"deleted": true,
		"source":  source,
		"status":  status,
	}
	if fallbackErr != nil {
		body["fallback_error"] = fallbackErr.Error()
	}
	s.writeDeviceResp(w, codeOK, "ok", body)
}

// fallbackToFiles 删除 DB 记录后按优先级恢复文件/自签材料。
func (s *Server) fallbackToFiles(purpose string) error {
	switch purpose {
	case certmgr.PurposeCA:
		if err := ca.LoadLocalCAFromFiles(""); err != nil {
			return err
		}
		s.certState.setSource(purpose, "file")
		return nil
	case certmgr.PurposeServerAuth:
		cert := strings.TrimSpace(s.config.ServerCertFile)
		key := strings.TrimSpace(s.config.ServerKeyFile)
		if cert == "" || key == "" || !fileExists(cert) || !fileExists(key) {
			if s.mutualAuthEnabled() {
				return errors.New("no server-auth files for fallback")
			}
			s.certState.setSource(purpose, "none")
			return nil
		}
		if err := ca.LoadServerAuthFromFiles(cert, key); err != nil {
			return err
		}
		s.certState.setSource(purpose, "file")
		return nil
	case certmgr.PurposeHTTPS:
		s.httpsCert.clear()
		if !s.config.DeviceTLS {
			// 未启用 HTTPS 时 6999/7443 走明文，无需回退证书
			s.certState.setSource(purpose, "none")
			return nil
		}
		s.setupHTTPSCertFromFiles()
		// setup 内部在生成自签失败时不会报错，这里仅回传来源
		if s.httpsCert.get() == nil {
			return errors.New("no usable https certificate after delete")
		}
		return nil
	}
	return nil
}

func (s *Server) handleClearPreviousCA(w http.ResponseWriter, r *http.Request) {
	force := r.URL.Query().Get("force") == "1" || r.URL.Query().Get("force") == "true"
	affected := s.countEncryptedCredentials()
	if affected > 0 && !force {
		s.writeDeviceResp(w, codeCertConflict,
			"clearing previous CA key would orphan encrypted device passwords (require force=1)",
			map[string]interface{}{"affected_credentials": affected})
		return
	}
	// 清除旧 CA 私钥前归档，支持后续恢复。
	if _, berr := s.createCertBackup(certmgr.PurposeCAPrevious, "clear_previous_ca",
		r.URL.Query().Get("backup_comment")); berr != nil {
		logger.Errorf("[CERT] backup previous CA before clear failed: %v", berr)
		s.writeDeviceResp(w, codeInternal, "create certificate backup failed", nil)
		return
	}
	if err := s.deletePreviousCA(); err != nil {
		logger.Errorf("[CERT] clear previous CA failed: %v", err)
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}
	if err := ca.Get().SetPreviousCA(nil); err != nil {
		logger.Warnf("[CERT] clear runtime previous CA failed: %v", err)
	}
	logger.Infof("[CERT] cleared previous CA key: affected_credentials=%d remote=%s", affected, clientIP(r))
	s.writeDeviceResp(w, codeOK, "ok", map[string]interface{}{
		"cleared":              true,
		"affected_credentials": affected,
		"warnings":             []string{"旧 CA 公钥加密的历史设备密码将无法解密"},
	})
}

// ---------- 备份 ----------

// certBackupMaterial 返回槽位当前实际材料（DB 记录优先，其次是文件/自签运行时材料）。
func (s *Server) certBackupMaterial(purpose string) *models.CertificateBackup {
	if row, err := s.getCertRow(purpose); err == nil && row != nil &&
		strings.TrimSpace(row.CertPEM) != "" && strings.TrimSpace(row.KeyPEM) != "" {
		b := &models.CertificateBackup{
			Purpose:           purpose,
			CertPEM:           row.CertPEM,
			ChainPEM:          row.ChainPEM,
			KeyPEM:            row.KeyPEM,
			Source:            row.Source,
			Version:           row.Version,
			Subject:           row.Subject,
			FingerprintSHA256: row.FingerprintSHA256,
		}
		if !row.NotAfter.IsZero() {
			t := row.NotAfter
			b.NotAfter = &t
		}
		// 内部槽位（ca-previous）行不写元数据，展示前从证书内容补齐。
		if b.Subject == "" && b.FingerprintSHA256 == "" {
			if leaf := parseLeaf(row.CertPEM); leaf != nil {
				b.Subject = leaf.Subject.String()
				b.FingerprintSHA256 = certmgr.Fingerprint(leaf)
				if b.NotAfter == nil {
					t := leaf.NotAfter
					b.NotAfter = &t
				}
			}
		}
		return b
	}

	certPEM, chainPEM, keyPEM := s.runtimeCertPEMs(purpose)
	if strings.TrimSpace(certPEM) == "" && strings.TrimSpace(keyPEM) == "" {
		return nil
	}
	b := &models.CertificateBackup{
		Purpose:  purpose,
		CertPEM:  certPEM,
		ChainPEM: chainPEM,
		KeyPEM:   keyPEM,
		Source:   s.certState.source(purpose),
	}
	if leaf := parseLeaf(certPEM); leaf != nil {
		t := leaf.NotAfter
		b.Subject = leaf.Subject.String()
		b.NotAfter = &t
		b.FingerprintSHA256 = certmgr.Fingerprint(leaf)
	}
	return b
}

// runtimeCertPEMs 读取非 DB 来源（配置文件/运行时自签）的当前材料。
func (s *Server) runtimeCertPEMs(purpose string) (certPEM, chainPEM, keyPEM string) {
	svc := ca.Get()
	switch purpose {
	case certmgr.PurposeCA:
		if svc == nil || !svc.HasLocalCA() {
			return "", "", ""
		}
		return string(svc.GetPublicKeyPEM()), "", string(svc.GetLocalKeyPEM())
	case certmgr.PurposeServerAuth:
		if svc == nil || !svc.HasServerAuth() {
			return "", "", ""
		}
		leaf, chain := splitPEMChain(svc.GetServerCertChain())
		return leaf, chain, string(svc.GetServerKeyPEM())
	case certmgr.PurposeHTTPS:
		certFile, keyFile := s.deviceTLSFiles()
		certBytes, err := os.ReadFile(certFile)
		if err != nil {
			return "", "", ""
		}
		keyBytes, err := os.ReadFile(keyFile)
		if err != nil {
			return "", "", ""
		}
		leaf, chain := splitPEMChain(certBytes)
		return leaf, chain, string(keyBytes)
	}
	return "", "", ""
}

// deviceTLSFiles 返回 HTTPS 槽位当前使用的证书/私钥文件（不触发重新生成）。
func (s *Server) deviceTLSFiles() (string, string) {
	cert := strings.TrimSpace(s.config.DeviceCertFile)
	key := strings.TrimSpace(s.config.DeviceKeyFile)
	if cert != "" && key != "" && fileExists(cert) && fileExists(key) {
		return cert, key
	}
	return defaultCertFile, defaultKeyFile
}

// splitPEMChain 把证书 PEM 拆成叶子证书与其余链证书。
func splitPEMChain(data []byte) (cert, chain string) {
	rest := data
	for {
		block, r := pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			enc := pem.EncodeToMemory(block)
			if cert == "" {
				cert = string(enc)
			} else {
				chain += string(enc)
			}
		}
		rest = r
	}
	return cert, chain
}

// createCertBackup 在修改/删除前生成备份快照；槽位无材料时跳过（返回 nil, nil）。
func (s *Server) createCertBackup(purpose, trigger, comment string) (*models.CertificateBackup, error) {
	b := s.certBackupMaterial(purpose)
	if b == nil {
		return nil, nil
	}
	b.Trigger = trigger
	b.Comment = clipBackupComment(comment)
	if err := s.db.Create(b).Error; err != nil {
		return nil, err
	}
	logger.Infof("[CERT] backup created: purpose=%s trigger=%s id=%d comment=%q", purpose, trigger, b.ID, b.Comment)
	return b, nil
}

// clipBackupComment 截断备注到 200 个字符（按 rune，避免截断 UTF-8）。
func clipBackupComment(s string) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) > 200 {
		r = r[:200]
	}
	return string(r)
}

// handleCertBackupRoute 备份接口入口：
//   - GET    /api/v1/certificates/backups
//   - DELETE /api/v1/certificates/backups/{id}
//   - POST   /api/v1/certificates/backups/{id}/restore
func (s *Server) handleCertBackupRoute(w http.ResponseWriter, r *http.Request, rest []string) {
	switch {
	case len(rest) == 0:
		if r.Method != http.MethodGet {
			s.writeDeviceResp(w, codeBadParam, "method not allowed", nil)
			return
		}
		s.handleCertBackupList(w, r)
	case len(rest) == 1:
		if r.Method != http.MethodDelete {
			s.writeDeviceResp(w, codeBadParam, "method not allowed", nil)
			return
		}
		s.handleCertBackupDelete(w, r, rest[0])
	case len(rest) == 2 && rest[1] == "restore":
		if r.Method != http.MethodPost {
			s.writeDeviceResp(w, codeBadParam, "method not allowed", nil)
			return
		}
		s.handleCertBackupRestore(w, r, rest[0])
	default:
		s.writeDeviceResp(w, codeBadParam, "invalid path", nil)
	}
}

func (s *Server) handleCertBackupList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page, _ := strconv.Atoi(q.Get("page"))
	if page <= 0 {
		page = 1
	}
	pageSize, _ := strconv.Atoi(q.Get("page_size"))
	if pageSize <= 0 {
		pageSize = 20
	}
	if pageSize > maxPageSize {
		pageSize = maxPageSize
	}

	query := s.db.Model(&models.CertificateBackup{})
	if purpose := strings.TrimSpace(q.Get("purpose")); purpose != "" {
		query = query.Where("purpose = ?", purpose)
	}
	var total int64
	if err := query.Count(&total).Error; err != nil {
		logger.Errorf("[CERT] count backups failed: %v", err)
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}
	var rows []models.CertificateBackup
	if err := query.Order("id DESC").
		Offset((page - 1) * pageSize).Limit(pageSize).
		Find(&rows).Error; err != nil {
		logger.Errorf("[CERT] list backups failed: %v", err)
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}

	// 每个槽位最新一条受保护：只允许恢复，不允许删除。
	protected := map[string]uint{}
	var newest []struct {
		Purpose string
		MaxID   uint
	}
	if err := s.db.Model(&models.CertificateBackup{}).
		Select("purpose, MAX(id) AS max_id").Group("purpose").Scan(&newest).Error; err != nil {
		logger.Warnf("[CERT] query newest backups failed: %v", err)
	}
	for _, n := range newest {
		protected[n.Purpose] = n.MaxID
	}

	items := make([]map[string]interface{}, 0, len(rows))
	for _, row := range rows {
		item := map[string]interface{}{
			"id":                 row.ID,
			"purpose":            row.Purpose,
			"source":             row.Source,
			"version":            row.Version,
			"subject":            row.Subject,
			"fingerprint_sha256": row.FingerprintSHA256,
			"trigger":            row.Trigger,
			"comment":            row.Comment,
			"has_key":            row.KeyPEM != "",
			"protected":          protected[row.Purpose] == row.ID,
			"created_at":         row.CreatedAt.Format(time.RFC3339),
		}
		if row.NotAfter != nil {
			item["not_after"] = row.NotAfter.Format(time.RFC3339)
		}
		items = append(items, item)
	}

	s.writeDeviceResp(w, codeOK, "ok", map[string]interface{}{
		"total":     total,
		"page":      page,
		"page_size": pageSize,
		"items":     items,
	})
}

func (s *Server) handleCertBackupDelete(w http.ResponseWriter, r *http.Request, idStr string) {
	id, err := strconv.ParseUint(idStr, 10, 64)
	if err != nil || id == 0 {
		s.writeDeviceResp(w, codeBadParam, "invalid backup id", nil)
		return
	}
	var b models.CertificateBackup
	if err := s.db.First(&b, id).Error; errors.Is(err, gorm.ErrRecordNotFound) {
		s.writeDeviceResp(w, codeNotFound, "backup not found", nil)
		return
	} else if err != nil {
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}

	var newest models.CertificateBackup
	if err := s.db.Where("purpose = ?", b.Purpose).Order("id DESC").First(&newest).Error; err != nil {
		logger.Errorf("[CERT] query newest backup failed: purpose=%s err=%v", b.Purpose, err)
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}
	if newest.ID == b.ID {
		s.writeDeviceResp(w, codeCertConflict, "最新备份不可删除，只能恢复", map[string]interface{}{
			"id":      b.ID,
			"purpose": b.Purpose,
		})
		return
	}

	if err := s.db.Delete(&models.CertificateBackup{}, b.ID).Error; err != nil {
		logger.Errorf("[CERT] delete backup failed: id=%d err=%v", b.ID, err)
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}
	logger.Infof("[CERT] backup deleted: id=%d purpose=%s remote=%s", b.ID, b.Purpose, clientIP(r))
	s.writeDeviceResp(w, codeOK, "ok", map[string]interface{}{"id": b.ID, "deleted": true})
}

func (s *Server) handleCertBackupRestore(w http.ResponseWriter, r *http.Request, idStr string) {
	id, err := strconv.ParseUint(idStr, 10, 64)
	if err != nil || id == 0 {
		s.writeDeviceResp(w, codeBadParam, "invalid backup id", nil)
		return
	}
	var req certRestoreRequest
	if code, _ := s.decodeCertBody(w, r, &req); code != codeOK {
		// 空请求体视为无备注，继续处理。
		req = certRestoreRequest{}
	}

	var b models.CertificateBackup
	if err := s.db.First(&b, id).Error; errors.Is(err, gorm.ErrRecordNotFound) {
		s.writeDeviceResp(w, codeNotFound, "backup not found", nil)
		return
	} else if err != nil {
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}

	// 恢复旧 CA 私钥材料：不参与运行时证书校验，仅回写 DB 与解密兜底。
	if b.Purpose == certmgr.PurposeCAPrevious {
		if _, berr := s.createCertBackup(certmgr.PurposeCAPrevious, "restore", req.BackupComment); berr != nil {
			logger.Errorf("[CERT] backup previous CA before restore failed: %v", berr)
			s.writeDeviceResp(w, codeInternal, "create certificate backup failed", nil)
			return
		}
		if err := ca.Get().SetPreviousCA([]byte(b.KeyPEM)); err != nil {
			logger.Errorf("[CERT] restore previous CA failed: %v", err)
			s.writeDeviceResp(w, codeCertInvalid, "restore previous CA failed: "+err.Error(), nil)
			return
		}
		s.savePreviousCA([]byte(b.CertPEM), []byte(b.KeyPEM))
		logger.Infof("[CERT] previous CA restored from backup: id=%d remote=%s", b.ID, clientIP(r))
		s.writeDeviceResp(w, codeOK, "ok", map[string]interface{}{
			"restored": true,
			"purpose":  b.Purpose,
		})
		return
	}

	if !isPublicPurpose(b.Purpose) {
		s.writeDeviceResp(w, codeBadParam, "invalid backup purpose", nil)
		return
	}

	res := certmgr.Validate(b.Purpose, b.CertPEM, b.ChainPEM, b.KeyPEM,
		certmgr.Options{Host: s.config.XfrpcServerAddr})
	if !res.Valid() {
		s.writeDeviceResp(w, codeCertInvalid, "backup certificate is no longer valid", map[string]interface{}{
			"errors":   res.Issues,
			"warnings": res.Warnings,
		})
		return
	}

	applyNow := boolOr(req.ApplyNow, true)
	comment := fmt.Sprintf("restore from backup #%d", b.ID)
	body, code, msg := s.persistAndApply(b.Purpose, res.Material, comment, applyNow, true, req.Force,
		"restore", req.BackupComment)
	if body == nil {
		body = map[string]interface{}{}
	}
	body["restored"] = true
	body["backup_id"] = b.ID
	s.writeDeviceResp(w, code, msg, body)
}

// ---------- 生成 ----------

func (s *Server) handleCertGenerate(w http.ResponseWriter, r *http.Request, purpose string) {
	var opt certmgr.GenerateOptions
	if code, msg := s.decodeCertBody(w, r, &opt); code != codeOK {
		s.writeDeviceResp(w, code, msg, nil)
		return
	}
	mat, issues, warnings, err := certmgr.Generate(purpose, opt)
	if err != nil {
		logger.Errorf("[CERT] generate %s failed: %v", purpose, err)
		s.writeDeviceResp(w, codeInternal, "generate failed: "+err.Error(), nil)
		return
	}
	if len(issues) > 0 {
		s.writeDeviceResp(w, codeCertInvalid, "certificate generation failed", map[string]interface{}{
			"errors":   issues,
			"warnings": warnings,
		})
		return
	}
	s.writeDeviceResp(w, codeOK, "ok", map[string]interface{}{
		"purpose":   purpose,
		"cert_pem":  string(mat.CertPEM),
		"chain_pem": string(mat.ChainPEM),
		"key_pem":   string(mat.KeyPEM),
		"meta":      metaMap(mat.Meta),
		"warnings":  warnings,
	})
}

// ---------- DB 辅助 ----------

func (s *Server) getCertRow(purpose string) (*models.Certificate, error) {
	var row models.Certificate
	err := s.db.Where("purpose = ?", purpose).First(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &row, nil
}

func (s *Server) markCertFailed(purpose, msg string) {
	if err := s.db.Model(&models.Certificate{}).Where("purpose = ?", purpose).
		Updates(map[string]interface{}{"status": "apply_failed", "last_error": msg}).Error; err != nil {
		logger.Warnf("[CERT] mark apply_failed failed: purpose=%s err=%v", purpose, err)
	}
}

func (s *Server) markCertApplied(purpose string) {
	now := time.Now()
	if err := s.db.Model(&models.Certificate{}).Where("purpose = ?", purpose).
		Updates(map[string]interface{}{"status": "active", "last_error": "", "applied_at": now}).Error; err != nil {
		logger.Warnf("[CERT] mark active failed: purpose=%s err=%v", purpose, err)
	}
}

func (s *Server) countEncryptedCredentials() int {
	var n int64
	if err := s.db.Model(&models.Device{}).
		Where("deleted_at IS NULL AND password <> ''").Count(&n).Error; err != nil {
		logger.Warnf("[CERT] count encrypted credentials failed: %v", err)
		return 0
	}
	return int(n)
}

// savePreviousCA 把当前 CA 材料存为 ca-previous（CA 轮换后解密兜底）。
func (s *Server) savePreviousCA(certPEM, keyPEM []byte) {
	if len(keyPEM) == 0 {
		return
	}
	now := time.Now()
	existing, err := s.getCertRow(certmgr.PurposeCAPrevious)
	if err != nil {
		logger.Warnf("[CERT] query previous CA failed: %v", err)
		return
	}
	if existing == nil {
		row := &models.Certificate{
			Purpose:   certmgr.PurposeCAPrevious,
			CertPEM:   string(certPEM),
			KeyPEM:    string(keyPEM),
			Source:    "db",
			Version:   1,
			Status:    "active",
			AppliedAt: &now,
			Comment:   "retained for legacy credential decryption",
		}
		if err := s.db.Create(row).Error; err != nil {
			logger.Warnf("[CERT] create previous CA row failed: %v", err)
		}
		return
	}
	if err := s.db.Model(&models.Certificate{}).Where("id = ?", existing.ID).
		Updates(map[string]interface{}{
			"cert_pem": string(certPEM),
			"key_pem":  string(keyPEM),
			"status":   "active",
		}).Error; err != nil {
		logger.Warnf("[CERT] update previous CA row failed: %v", err)
	}
}

func (s *Server) previousCAKeyPEM() []byte {
	row, err := s.getCertRow(certmgr.PurposeCAPrevious)
	if err != nil || row == nil {
		return nil
	}
	return []byte(row.KeyPEM)
}

func (s *Server) hasPreviousCARow() bool {
	row, err := s.getCertRow(certmgr.PurposeCAPrevious)
	return err == nil && row != nil && row.KeyPEM != ""
}

func (s *Server) deletePreviousCA() error {
	return s.db.Where("purpose = ?", certmgr.PurposeCAPrevious).Delete(&models.Certificate{}).Error
}

// ---------- 通用工具 ----------

// decodeCertBody 限制请求体大小并解析 JSON。
func (s *Server) decodeCertBody(w http.ResponseWriter, r *http.Request, v interface{}) (int, string) {
	r.Body = http.MaxBytesReader(w, r.Body, certmgr.MaxRequestBytes)
	if err := decodeJSON(r, v); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) || strings.Contains(err.Error(), "request body too large") {
			return codeCertTooLarge, "request body exceeds 1 MiB"
		}
		return codeBadParam, "invalid JSON: " + err.Error()
	}
	return codeOK, ""
}

func issueSummary(issues []certmgr.Issue) string {
	parts := make([]string, 0, len(issues))
	for _, is := range issues {
		parts = append(parts, is.Field+": "+is.Message)
	}
	return strings.Join(parts, "; ")
}

func metaMap(m certmgr.Meta) map[string]interface{} {
	sans := m.SANs
	if sans == nil {
		sans = []string{}
	}
	return map[string]interface{}{
		"subject":            m.Subject,
		"issuer":             m.Issuer,
		"serial":             m.Serial,
		"key_type":           m.KeyType,
		"key_bits":           m.KeyBits,
		"not_before":         m.NotBefore.Format(time.RFC3339),
		"not_after":          m.NotAfter.Format(time.RFC3339),
		"days_left":          int(m.NotAfter.Sub(time.Now()).Hours() / 24),
		"sans":               sans,
		"fingerprint_sha256": m.FingerprintSHA256,
		"spki_sha256":        m.SPKISHA256,
	}
}

func rowMetaMap(row *models.Certificate) map[string]interface{} {
	leaf := parseLeaf(row.CertPEM)
	item := map[string]interface{}{
		"source":     row.Source,
		"version":    row.Version,
		"status":     row.Status,
		"last_error": row.LastError,
		"comment":    row.Comment,
		"has_key":    row.KeyPEM != "",
	}
	if row.AppliedAt != nil {
		item["applied_at"] = row.AppliedAt.Format(time.RFC3339)
	}
	fillMetaFields(item, leaf, row.SANs)
	return item
}

func parseLeaf(certPEM string) *x509.Certificate {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}
	return cert
}

func publicKeyInfo(cert *x509.Certificate) (string, int) {
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", pub.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA", pub.Curve.Params().BitSize
	default:
		return "UNKNOWN", 0
	}
}

func serialString(cert *x509.Certificate) string {
	if cert.SerialNumber == nil {
		return ""
	}
	return strings.ToUpper(cert.SerialNumber.Text(16))
}

func firstCertPEM(chain []byte) []byte {
	block, _ := pem.Decode(chain)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil
	}
	return pem.EncodeToMemory(block)
}

func restCertPEM(chain []byte) []byte {
	block, rest := pem.Decode(chain)
	if block == nil {
		return nil
	}
	out := []byte{}
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type == "CERTIFICATE" {
			out = append(out, pem.EncodeToMemory(b)...)
		}
	}
	return out
}

func tlsCertPEMs(c *tls.Certificate) (leafPEM, chainPEM []byte) {
	for i, der := range c.Certificate {
		p := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		if i == 0 {
			leafPEM = p
		} else {
			chainPEM = append(chainPEM, p...)
		}
	}
	return leafPEM, chainPEM
}

func signerPEM(key interface{}) []byte {
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil
	}
	der, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		return nil
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}
