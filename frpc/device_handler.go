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
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"frps_helper/internal/metrics"
	"frps_helper/models"
	"frps_helper/pkg/ca"
	"frps_helper/pkg/logger"
	"frps_helper/wifiagent"
)

// ---------- 请求/响应类型 ----------

type joinRequest struct {
	DeviceID string `json:"device_id"`
	Board    string `json:"board"`
	Model    string `json:"model"`
	Hostname string `json:"hostname"`
	IP       string `json:"ip"`
	MAC      string `json:"mac"`
	LocalIf  string `json:"local_if"`
	PubKey   string `json:"pub_key"`

	// 双向认证（mutual_auth=true 时必填，方案 D 公钥钉扎）：
	// 设备不出示证书，pub_key 即设备身份公钥，signature 用对应私钥生成。
	Nonce     string `json:"nonce"`
	TS        int64  `json:"ts"`
	Signature string `json:"signature"`
}

type statusRequest struct {
	CPUTemp    float64 `json:"cpu_temp"`
	MemTotal   uint64  `json:"mem_total"`
	MemFree    uint64  `json:"mem_free"`
	DiskTotal  uint64  `json:"disk_total"`
	DiskFree   uint64  `json:"disk_free"`
	NetRxBytes uint64  `json:"net_rx_bytes"`
	NetTxBytes uint64  `json:"net_tx_bytes"`
	IP         string  `json:"ip"` // local_if 的 IPv4

	// 双向认证（mutual_auth=true 时必填）
	TS        int64  `json:"ts"`
	Signature string `json:"signature"`
}

type authRequest struct {
	DeviceID string `json:"device_id"`
	Username string `json:"username"`
	Password string `json:"password"`

	// 双向认证（mutual_auth=true 时必填）
	SessionID   string `json:"session_id"`
	Credentials string `json:"credentials"`
	TS          int64  `json:"ts"`
	Signature   string `json:"signature"`
}

type authResponseBody struct {
	Token     string `json:"token"`
	ExpiresIn int    `json:"expires_in"`
	DeviceID  string `json:"device_id"`
}

const authTokenTTL = 86400 // 24h

// ---------- 双向认证：签名原文构造 ----------

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// canonJoinReq 构造 join 签名原文（与设备端 protocol_canon_join_req 一致）：
// xfrpc-auth-v1 / join / device_id / mac / nonce / ts / sha256(pubkey_pem)
// 末行绑定公钥摘要，防止公钥抢注（方案 D 公钥钉扎）。
func canonJoinReq(deviceID, mac, nonce string, ts int64, pubkeyPEM string) string {
	return fmt.Sprintf("xfrpc-auth-v1\njoin\n%s\n%s\n%s\n%d\n%s",
		deviceID, mac, nonce, ts, sha256Hex(pubkeyPEM))
}

func canonJoinResp(deviceID, nonce string, ts int64, sessionID, addr string, port int) string {
	return fmt.Sprintf("xfrpc-auth-v1\njoin-resp\n%s\n%s\n%d\n%s\n%s\n%d",
		deviceID, nonce, ts, sessionID, addr, port)
}

func canonStatusReq(sessionID string, ts int64) string {
	return fmt.Sprintf("xfrpc-auth-v1\nstatus\n%s\n%d", sessionID, ts)
}

func canonStatusResp(sessionID string, ts int64, code int) string {
	return fmt.Sprintf("xfrpc-auth-v1\nstatus-resp\n%s\n%d\n%d",
		sessionID, ts, code)
}

func canonAuthReq(sessionID string, ts int64, username, password, credentials string) string {
	hu := sha256Hex(username)
	hp := sha256Hex(password)
	hc := sha256Hex(credentials)
	return fmt.Sprintf("xfrpc-auth-v1\nauth\n%s\n%d\n%s\n%s\n%s",
		sessionID, ts, hu, hp, hc)
}

func canonAuthResp(sessionID string, ts int64, code int) string {
	return fmt.Sprintf("xfrpc-auth-v1\nauth-resp\n%s\n%d\n%d",
		sessionID, ts, code)
}

// timeSyncBody 返回随 join/status 响应下发的时钟与时区字段。
// 这些字段只放在 body 中，不参与 canonJoinResp/canonStatusResp 签名原文，
// 保证两端签名校验逐字节一致。
func (s *Server) timeSyncBody() map[string]interface{} {
	servers := s.config.NTPServersVal()
	return map[string]interface{}{
		"server_time": time.Now().Unix(),
		"tz_iana":     s.config.TZIANAVal(),
		"tz_posix":    s.config.TZPosixVal(),
		"ntp_servers": servers,
	}
}

// handleTime 免鉴权时钟引导接口：设备本机时钟严重偏差导致 TLS 证书
// 校验失败时，先以不校验证书的方式取回服务器时间与国际时区，校正后
// 再重试 join。响应结构与 join/status 的 body 一致。
func (s *Server) handleTime(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		s.writeDeviceResp(w, codeBadParam, "method not allowed", nil)
		return
	}
	s.writeDeviceResp(w, codeOK, "ok", s.timeSyncBody())
}

// ---------- 双向认证：带签名的响应写入 ----------

// writeStatusResp 专用于 status 响应的签名写入。
func (s *Server) writeStatusResp(w http.ResponseWriter, code int, msg string,
	body interface{}, sessionID string) {
	ts := time.Now().Unix()

	if code != 0 {
		s.writeDeviceResp(w, code, msg, body)
		return
	}

	canon := canonStatusResp(sessionID, ts, code)
	resp := map[string]interface{}{
		"error_code": code,
		"msg":        msg,
		"body":       body,
	}

	caSvc := ca.Get()
	if caSvc != nil {
		sig, err := caSvc.SignWithServerKey([]byte(canon))
		if err != nil {
			logger.Errorf("[FRPC] server sign status response failed: %v", err)
		} else {
			resp["ts"] = ts
			resp["signature"] = sig
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(resp)
}

// writeAuthRespSigned 专用于 auth 响应的签名写入。
func (s *Server) writeAuthRespSigned(w http.ResponseWriter, code int, msg string,
	body interface{}, sessionID string) {
	ts := time.Now().Unix()

	if code != 0 {
		s.writeDeviceResp(w, code, msg, body)
		return
	}

	canon := canonAuthResp(sessionID, ts, code)
	resp := map[string]interface{}{
		"error_code": code,
		"msg":        msg,
		"body":       body,
	}

	caSvc := ca.Get()
	if caSvc != nil {
		sig, err := caSvc.SignWithServerKey([]byte(canon))
		if err != nil {
			logger.Errorf("[FRPC] server sign auth response failed: %v", err)
		} else {
			resp["ts"] = ts
			resp["signature"] = sig
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(resp)
}

// ---------- 设备服务器启动 ----------

func (s *Server) startDeviceServer(ctx context.Context) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/join", s.handleJoin)
	mux.HandleFunc("/api/v1/auth", s.handleAuth)
	mux.HandleFunc("/api/v1/health", s.handleDeviceHealth)
	mux.HandleFunc("/api/v1/time", s.handleTime)
	wifiagent.Register(mux, s.db)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/v1/status/"):
			sid := strings.TrimPrefix(r.URL.Path, "/api/v1/status/")
			s.handleStatus(w, r, sid)
		default:
			http.NotFound(w, r)
		}
	})

	addr := fmt.Sprintf(":%d", s.config.DevicePort)
	s.deviceServer = &http.Server{Addr: addr, Handler: mux}

	// 启动会话清理 + 离线检测
	s.deviceCleanupStop = make(chan struct{})
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				s.mgr.cleanupExpiredSessions()
				s.markOfflineDevices()
			case <-s.deviceCleanupStop:
				return
			}
		}
	}()

	useTLS := s.config.DeviceTLS
	if useTLS && s.httpsCert.get() == nil {
		logger.Warnf("[FRPC] device TLS enabled but no certificate available, fallback to HTTP")
		useTLS = false
	}
	if useTLS {
		// 证书由证书管理接口热替换（GetCertificate），不再绑定具体文件。
		s.deviceServer.TLSConfig = s.tlsConfig()
	}

	go func() {
		if useTLS {
			logger.Infof("[FRPC] device server starting on %s (HTTPS)", addr)
			if err := s.deviceServer.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
				logger.Errorf("[FRPC] device server (TLS) error: %v", err)
			}
		} else {
			logger.Infof("[FRPC] device server starting on %s (HTTP)", addr)
			if err := s.deviceServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				logger.Errorf("[FRPC] device server error: %v", err)
			}
		}
	}()

	return nil
}

// ---------- handlers ----------

func (s *Server) handleJoin(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	result := "error"
	defer func() {
		metrics.DeviceJoinTotal.WithLabelValues(result).Inc()
		metrics.DeviceJoinDuration.Observe(time.Since(start).Seconds())
	}()

	ip := clientIP(r)

	if r.Method != http.MethodPost {
		logger.Warnf("[FRPC JOIN] rejected: method not allowed, method=%s ip=%s", r.Method, ip)
		result = "reject"
		s.writeDeviceResp(w, codeBadParam, "method not allowed", nil)
		return
	}

	if !s.joinLimiter.allow(ip) {
		logger.Warnf("[FRPC JOIN] rejected: rate limit, ip=%s", ip)
		result = "reject"
		s.writeDeviceResp(w, codeNotAuthorized, "rate limit", nil)
		return
	}

	var req joinRequest
	if err := decodeJSON(r, &req); err != nil {
		logger.Warnf("[FRPC JOIN] rejected: invalid JSON, ip=%s err=%v", ip, err)
		result = "reject"
		s.writeDeviceResp(w, codeBadParam, "invalid JSON: "+err.Error(), nil)
		return
	}

	req.MAC = strings.ToLower(strings.TrimSpace(req.MAC))
	if req.MAC == "" {
		logger.Warnf("[FRPC JOIN] rejected: mac is required, ip=%s", ip)
		result = "reject"
		s.writeDeviceResp(w, codeBadParam, "mac is required", nil)
		return
	}
	if !macPattern.MatchString(req.MAC) {
		logger.Warnf("[FRPC JOIN] rejected: invalid mac format, mac=%s ip=%s", req.MAC, ip)
		result = "reject"
		s.writeDeviceResp(w, codeBadParam, "mac format invalid (expected 12 lowercase hex)", nil)
		return
	}

	deviceID := req.DeviceID
	if deviceID == "" {
		deviceID = req.MAC
	}

	// ── 双向认证（方案 D 公钥钉扎）：验签请求 ──
	var pinnedKey string
	if s.mutualAuthEnabled() {
		pubKeyPEM, err := s.verifyJoinMutualAuth(req, deviceID, ip)
		if err != nil {
			// 根据错误类型写响应
			switch {
			case strings.Contains(err.Error(), "missing"):
				result = "reject"
				s.writeDeviceResp(w, codeBadParam, "missing pub_key/nonce/ts/signature", nil)
			case strings.Contains(err.Error(), "ts out of window"):
				result = "reject"
				s.writeDeviceResp(w, codeSessionInvalid, "clock skew", nil)
			case strings.Contains(err.Error(), "pubkey") || strings.Contains(err.Error(), "signature"):
				result = "reject"
				s.writeDeviceResp(w, codeNotAuthorized, "mutual auth failed", nil)
			default:
				s.writeDeviceResp(w, codeInternal, "internal error", nil)
			}
			return
		}
		pinnedKey = pubKeyPEM
	}

	// auto_register=false 时检查设备是否已存在
	if !s.autoRegisterEnabled() {
		device, err := s.getDeviceByDeviceID(deviceID)
		if err != nil {
			logger.Errorf("[FRPC JOIN] rejected: DB error, device_id=%s err=%v", deviceID, err)
			s.writeDeviceResp(w, codeInternal, "internal error", nil)
			return
		}
		if device == nil {
			// 记录"请求加入但未授权"的设备，便于管理员查看并手动批准
			s.recordPendingJoin(req, deviceID, ip)
			logger.Warnf("[FRPC JOIN] rejected: device not authorized (auto_register=false), device_id=%s ip=%s", deviceID, ip)
			result = "reject"
			s.writeDeviceResp(w, codeNotAuthorized, "device not authorized", nil)
			return
		}
	}

	// ── 双向认证：公钥钉扎（首次注册入库；同公钥幂等；不同公钥拒绝，防抢注）──
	if s.mutualAuthEnabled() {
		if err := s.pinDevicePubkey(deviceID, pinnedKey); err != nil {
			if errors.Is(err, errPubkeyConflict) {
				logger.Warnf("[FRPC JOIN] rejected: pubkey conflict (possible hijack), device_id=%s ip=%s", deviceID, ip)
				result = "reject"
				s.writeDeviceResp(w, codeNotAuthorized, "device_id already registered with different key", nil)
				return
			}
			logger.Errorf("[FRPC JOIN] pin device pubkey failed: device_id=%s err=%v", deviceID, err)
			s.writeDeviceResp(w, codeInternal, "internal error", nil)
			return
		}
	}

	// 创建新会话
	ttl := time.Duration(s.config.SessionTTLVal()) * time.Second
	sessionID := s.mgr.CreateSession(deviceID, req.MAC, ttl)

	// 创建或更新设备记录
	if err := s.upsertDeviceOnJoin(req, sessionID, ip); err != nil {
		logger.Errorf("[FRPC JOIN] upsert device failed: device_id=%s err=%v", deviceID, err)
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}

	interval := s.config.StatusInterval
	if interval <= 0 {
		interval = defaultStatusInterval
	}

	// 返回 CA 公钥（base64 编码的 PEM）
	var caPubKey string
	if caService := ca.Get(); caService != nil {
		caPubKey = base64.StdEncoding.EncodeToString(caService.GetPublicKeyPEM())
	}

	// 决定下发的 frpc_mode：设备配置优先，否则按 local_if IP 与套接字 IP 对比自动判断
	frpcMode := s.resolveFrpcMode(deviceID, req.IP, ip)

	body := map[string]interface{}{
		"session_id": sessionID,
		"xfrpc": map[string]interface{}{
			"server_addr": s.config.XfrpcServerAddr,
			"server_port": s.config.XfrpcServerPort,
		},
		"interval":   interval,
		"ca_pub_key": caPubKey,
		"frpc_mode":  frpcMode,
	}
	// 时钟/时区信息（不参与签名原文）
	for k, v := range s.timeSyncBody() {
		body[k] = v
	}

	// 下发每设备 RADIUS 对接参数（未启用或字段为空则整体不带 radius，
	// 设备端按缺失跳过）。
	if joinedDevice, err := s.getDeviceByDeviceID(deviceID); err == nil && joinedDevice != nil {
		if radBody := buildRadiusJoinBody(joinedDevice); radBody != nil {
			body["radius"] = radBody
		}
	}

	logger.Infof("[FRPC JOIN] device joined: device_id=%s mac=%s session_id=%s ip=%s frpc_mode=%d",
		deviceID, req.MAC, sessionID, ip, frpcMode)
	// 双向认证时走签名响应（下发服务器证书链 + nonce 回显 + 签名）
	result = "accept"
	if s.mutualAuthEnabled() {
		s.writeJoinSignedResp(w, body, deviceID, req.Nonce)
		return
	}
	s.writeDeviceResp(w, codeOK, "ok", body)
}

// buildRadiusJoinBody 依据设备记录组装 join 响应 body.radius。
// 字段名与设备端 xfrpc_loader protocol_parse_join_response 的 TLV 项一一对应。
// 认证/记账任一侧字段完整才输出该侧；两侧都不完整时返回 nil（整体不下发）。
func buildRadiusJoinBody(d *models.Device) map[string]interface{} {
	if d == nil {
		return nil
	}

	radius := map[string]interface{}{}
	if d.RadAuthServer != "" && d.RadAuthPort > 0 {
		radius["auth_server"] = d.RadAuthServer
		radius["auth_port"] = d.RadAuthPort
		if d.RadAuthSecret != "" {
			radius["auth_secret"] = d.RadAuthSecret
		}
	}
	if d.RadAcctServer != "" && d.RadAcctPort > 0 {
		radius["acct_server"] = d.RadAcctServer
		radius["acct_port"] = d.RadAcctPort
		if d.RadAcctSecret != "" {
			radius["acct_secret"] = d.RadAcctSecret
		}
	}
	if d.RadNasIP != "" {
		radius["nas_ip"] = d.RadNasIP
	}

	// 至少一侧完整（server+port）才有下发意义
	if d.RadAuthServer == "" && d.RadAcctServer == "" {
		return nil
	}
	return radius
}

// verifyJoinMutualAuth 验证 join 请求的双向认证字段（方案 D 公钥钉扎）：
//   - 校验 pub_key 为合法 RSA-2048 SPKI 公钥；
//   - 用该公钥验证签名，原文绑定 device_id/mac/nonce/ts/pubkey 摘要
//     （证明设备持有对应私钥，防抢注、防重放）。
//
// 返回公钥 PEM（原样保留，供钉扎入库）。
func (s *Server) verifyJoinMutualAuth(req joinRequest, deviceID, ip string) (string, error) {
	if req.PubKey == "" || req.Nonce == "" || req.TS <= 0 || req.Signature == "" {
		logger.Warnf("[FRPC JOIN] rejected: missing mutual auth fields, device_id=%s ip=%s", deviceID, ip)
		return "", fmt.Errorf("missing mutual auth fields")
	}

	// 时间戳窗口
	now := time.Now().Unix()
	window := int64(s.config.MutualAuthWindowVal())
	if now-req.TS > window || req.TS-now > window {
		logger.Warnf("[FRPC JOIN] rejected: ts out of window, device_id=%s ts=%d now=%d ip=%s", deviceID, req.TS, now, ip)
		return "", fmt.Errorf("ts out of window")
	}

	// 解析并校验设备公钥（RSA-2048 SPKI）
	pubKey, err := ca.ParseDevicePubkey(req.PubKey)
	if err != nil {
		logger.Warnf("[FRPC JOIN] rejected: invalid device pubkey, device_id=%s err=%v ip=%s", deviceID, err, ip)
		return "", fmt.Errorf("invalid pubkey: %w", err)
	}

	// 用请求中的公钥验签（原文末行绑定该公钥摘要，服务器钉扎同一公钥）
	canon := canonJoinReq(deviceID, req.MAC, req.Nonce, req.TS, req.PubKey)
	if err := ca.VerifyDeviceSignature(pubKey, canon, req.Signature); err != nil {
		logger.Warnf("[FRPC JOIN] rejected: signature verify failed, device_id=%s err=%v canon=%q pkhash=%s sig=%s ip=%s",
			deviceID, err, canon, sha256Hex(req.PubKey), req.Signature, ip)
		return "", fmt.Errorf("signature verify failed: %w", err)
	}

	logger.Infof("[FRPC JOIN] mutual auth verified (pubkey pinning): device_id=%s ip=%s", deviceID, ip)
	return req.PubKey, nil
}

// writeJoinSignedResp 构造 join 响应：服务器证书链 + 回显 nonce + ts + 签名。
func (s *Server) writeJoinSignedResp(w http.ResponseWriter, body map[string]interface{},
	deviceID, clientNonce string) {
	caSvc := ca.Get()
	if caSvc == nil {
		s.writeDeviceResp(w, codeInternal, "CA service not initialized", nil)
		return
	}

	serverCert := string(caSvc.GetServerCertChain())
	ts := time.Now().Unix()
	sessionID, _ := body["session_id"].(string)

	canon := canonJoinResp(deviceID, clientNonce, ts, sessionID,
		s.config.XfrpcServerAddr, s.config.XfrpcServerPort)

	sig, err := caSvc.SignWithServerKey([]byte(canon))
	if err != nil {
		logger.Errorf("[FRPC JOIN] server sign response failed: %v", err)
		s.writeDeviceResp(w, codeInternal, "server sign failed", nil)
		return
	}

	body["cert"] = serverCert
	body["nonce"] = clientNonce // 回显客户端 nonce（防重放核心）
	body["ts"] = ts
	body["signature"] = sig

	s.writeDeviceResp(w, codeOK, "ok", body)
}

// resolveFrpcMode 决定下发给设备的 frpc_mode：1=启动 xfrpc，0=不启动（仅保活上报）。
// 优先取设备表 frpc_mode 配置（on=强制开启，off=强制不执行）；
// 未配置时自动判断：join 报文中的 local_if IP 与客户端套接字 IP 一致
// （设备直连无 NAT，frp 隧道无意义）→ 0，否则 → 1。
// 报文 IP 为空无法比较时兜底返回 1（保持启动，不破坏现有行为）。
func (s *Server) resolveFrpcMode(deviceID, reportedIP, socketIP string) int {
	dev, err := s.getDeviceByDeviceID(deviceID)
	if err != nil {
		logger.Warnf("[FRPC JOIN] resolveFrpcMode DB error, fallback to auto: device_id=%s err=%v", deviceID, err)
	}
	if dev != nil {
		switch strings.ToLower(strings.TrimSpace(dev.FrpcMode)) {
		case "on":
			logger.Infof("[FRPC JOIN] frpc_mode=1 (config force on): device_id=%s", deviceID)
			return 1
		case "off":
			logger.Infof("[FRPC JOIN] frpc_mode=0 (config force off): device_id=%s", deviceID)
			return 0
		}
	}
	if reportedIP != "" && reportedIP == socketIP {
		logger.Infof("[FRPC JOIN] frpc_mode=0 (auto: local_if ip == socket ip %s): device_id=%s",
			socketIP, deviceID)
		return 0
	}
	logger.Infof("[FRPC JOIN] frpc_mode=1 (auto: local_if ip=%q socket ip=%q): device_id=%s",
		reportedIP, socketIP, deviceID)
	return 1
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request, sessionID string) {
	metrics.DeviceStatusTotal.Inc()

	if r.Method != http.MethodPost {
		s.writeDeviceResp(w, codeBadParam, "method not allowed", nil)
		return
	}

	if sessionID == "" {
		s.writeDeviceResp(w, codeBadParam, "session_id is required", nil)
		return
	}

	// 校验并续期会话
	deviceID, code, err := s.mgr.RecordStatus(sessionID)
	if err != nil {
		s.writeDeviceResp(w, code, err.Error(), nil)
		return
	}

	// ── 双向认证（方案 D）：设备私钥对 (session_id, ts) 签名 ──
	var st statusRequest
	if s.mutualAuthEnabled() {
		if err := decodeJSON(r, &st); err != nil {
			logger.Warnf("[FRPC STATUS] JSON parse failed: session_id=%s err=%v", sessionID, err)
			s.writeDeviceResp(w, codeBadParam, "invalid JSON", nil)
			return
		}
		if st.TS <= 0 || st.Signature == "" {
			logger.Warnf("[FRPC STATUS] rejected: missing ts/signature, session_id=%s device_id=%s", sessionID, deviceID)
			s.writeDeviceResp(w, codeNotAuthorized, "mutual auth required", nil)
			return
		}
		now := time.Now().Unix()
		window := int64(s.config.MutualAuthWindowVal())
		if now-st.TS > window || st.TS-now > window {
			logger.Warnf("[FRPC STATUS] rejected: ts out of window, session_id=%s device_id=%s ts=%d now=%d", sessionID, deviceID, st.TS, now)
			s.writeDeviceResp(w, codeSessionInvalid, "clock skew", nil)
			return
		}
		pubKey, err := s.getPinnedPubKey(deviceID)
		if err != nil {
			logger.Warnf("[FRPC STATUS] rejected: pinned pubkey unavailable, device_id=%s err=%v", deviceID, err)
			s.writeDeviceResp(w, codeNotAuthorized, "device pubkey not pinned", nil)
			return
		}
		canon := canonStatusReq(sessionID, st.TS)
		if err := ca.VerifyDeviceSignature(pubKey, canon, st.Signature); err != nil {
			logger.Warnf("[FRPC STATUS] rejected: signature verify failed, session_id=%s device_id=%s err=%v", sessionID, deviceID, err)
			s.writeDeviceResp(w, codeNotAuthorized, "signature verify failed", nil)
			return
		}
	}

	// 解析状态上报数据
	if !s.mutualAuthEnabled() {
		if err := decodeJSON(r, &st); err != nil {
			// 状态体解析失败不阻断会话续期，仅记录
			logger.Warnf("[FRPC STATUS] JSON parse failed (session still renewed): session_id=%s err=%v", sessionID, err)
		}
	}
	// 更新设备状态到 DB
	if err := s.updateDeviceStatus(deviceID, st); err != nil {
		logger.Warnf("[FRPC STATUS] DB update failed: device_id=%s err=%v", deviceID, err)
	}

	statusBody := map[string]interface{}{
		"session_id": sessionID,
		"timestamp":  time.Now().Format(time.RFC3339),
	}
	// 时钟/时区信息（不参与签名原文）
	for k, v := range s.timeSyncBody() {
		statusBody[k] = v
	}
	s.writeStatusResp(w, codeOK, "ok", statusBody, sessionID)
}

func (s *Server) handleAuth(w http.ResponseWriter, r *http.Request) {
	result := "fail"
	defer func() {
		metrics.DeviceAuthTotal.WithLabelValues(result).Inc()
	}()

	if r.Method != http.MethodPost {
		s.writeDeviceResp(w, codeBadParam, "method not allowed", nil)
		return
	}

	var req authRequest
	if err := decodeJSON(r, &req); err != nil {
		s.writeDeviceResp(w, codeAuthInvalidCreds, "invalid JSON: "+err.Error(), nil)
		return
	}

	deviceID := strings.TrimSpace(req.DeviceID)
	username := strings.TrimSpace(req.Username)
	password := strings.TrimSpace(req.Password)

	if deviceID == "" || username == "" || password == "" {
		s.writeDeviceResp(w, codeAuthInvalidCreds, "device_id, username, password are required", nil)
		return
	}

	// ── 双向认证（方案 D）：设备私钥签名验证 ──
	if s.mutualAuthEnabled() {
		if req.TS <= 0 || req.Signature == "" {
			logger.Warnf("[FRPC AUTH] rejected: missing ts/signature, device_id=%s", deviceID)
			s.writeDeviceResp(w, codeAuthDeviceDenied, "mutual auth required", nil)
			return
		}
		now := time.Now().Unix()
		window := int64(s.config.MutualAuthWindowVal())
		if now-req.TS > window || req.TS-now > window {
			logger.Warnf("[FRPC AUTH] rejected: ts out of window, device_id=%s ts=%d now=%d", deviceID, req.TS, now)
			s.writeDeviceResp(w, codeAuthInvalidCreds, "clock skew", nil)
			return
		}
		pubKey, err := s.getPinnedPubKey(deviceID)
		if err != nil {
			logger.Warnf("[FRPC AUTH] rejected: pinned pubkey unavailable, device_id=%s err=%v", deviceID, err)
			s.writeDeviceResp(w, codeAuthDeviceDenied, "device pubkey not pinned", nil)
			return
		}
		canon := canonAuthReq(req.SessionID, req.TS, username, password, req.Credentials)
		if err := ca.VerifyDeviceSignature(pubKey, canon, req.Signature); err != nil {
			logger.Warnf("[FRPC AUTH] rejected: signature verify failed, device_id=%s err=%v", deviceID, err)
			s.writeDeviceResp(w, codeAuthInvalidCreds, "signature verify failed", nil)
			return
		}
	}

	dbUser, dbPass, found, err := s.getDeviceCredentials(deviceID)
	if err != nil {
		logger.Errorf("[FRPC AUTH] DB error: device_id=%s err=%v", deviceID, err)
		s.writeDeviceResp(w, codeAuthInternal, "internal error", nil)
		return
	}
	if !found {
		s.writeDeviceResp(w, codeAuthDeviceDenied, "device not found", nil)
		return
	}
	if dbUser != username {
		s.writeDeviceResp(w, codeAuthInvalidCreds, "invalid credentials", nil)
		return
	}
	// 库中 password 为 CA 公钥加密后的密文，用私钥解密后与请求明文比对
	decrypted, err := ca.Get().Decrypt(dbPass)
	if err != nil {
		logger.Errorf("[FRPC AUTH] decrypt stored password failed: device_id=%s err=%v", deviceID, err)
		s.writeDeviceResp(w, codeAuthInternal, "internal error", nil)
		return
	}
	if string(decrypted) != password {
		s.writeDeviceResp(w, codeAuthInvalidCreds, "invalid credentials", nil)
		return
	}

	token := generateAuthToken()
	logger.Infof("[FRPC AUTH] device authenticated: device_id=%s token=%s", deviceID, maskToken(token))
	result = "success"

	// 双向认证时走签名响应（设备端用 join 缓存的证书链验签，防响应篡改）
	if s.mutualAuthEnabled() {
		s.writeAuthRespSigned(w, codeOK, "ok", authResponseBody{
			Token:     token,
			ExpiresIn: authTokenTTL,
			DeviceID:  deviceID,
		}, req.SessionID)
		return
	}
	s.writeDeviceResp(w, codeOK, "ok", authResponseBody{
		Token:     token,
		ExpiresIn: authTokenTTL,
		DeviceID:  deviceID,
	})
}

func (s *Server) handleDeviceHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"status":         "ok",
		"time":           time.Now().Format(time.RFC3339),
		"client_cnt":     s.mgr.ClientCount(),
		"online_devices": s.mgr.SessionCount(),
		"uptime":         s.mgr.Uptime(),
	})
}
