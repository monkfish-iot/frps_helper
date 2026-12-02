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

package radius

import (
	"context"
	"fmt"
	"time"

	"layeh.com/radius"
	"layeh.com/radius/rfc2865"

	"frps_helper/models"
	"frps_helper/pkg/ca"
	"frps_helper/pkg/logger"
)

// getRemoteAddr 获取客户端地址
func getRemoteAddr(r *radius.Request) string {
	if r.RemoteAddr != nil {
		return r.RemoteAddr.String()
	}
	return "unknown"
}

// startAuthService 启动认证服务（按 NAS-Identifier 选择每设备独立密钥，
// 查不到设备密钥时回退全局 auth_secret）
func (rs *RadiusServer) startAuthService() error {
	c := rs.c()
	addr := fmt.Sprintf("%s:%d", c.AuthListenAddr, c.AuthListenPort)

	srv := &udpRadiusServer{
		name:     "AUTH",
		addr:     addr,
		kind:     secretKindAuth,
		handler:  radius.HandlerFunc(rs.handleAuth),
		wg:       &rs.wg,
		resolve:  rs.resolveDeviceSecret(secretKindAuth),
		fallback: c.AuthSecret,
		candidates: func() []passwordCandidate {
			return rs.secretCandidates(rs.c())
		},
	}
	if err := srv.listenAndServe(); err != nil {
		return err
	}
	rs.authUdp = srv
	logger.Infof("[RADIUS] auth server starting on %s (per-device secret by NAS-Identifier)", addr)
	return nil
}

// handleAuth 处理认证请求（UDP，PAP）。
// 设备级认证：User-Name 匹配 devices.user_name → CA 解密比对
// （NAS 设备自身接入凭证）。
// 统一打点：monkfish_frps_helper_radius_auth_requests_total{source,result} 与耗时。
func (rs *RadiusServer) handleAuth(w radius.ResponseWriter, r *radius.Request) {
	start := time.Now()
	c := rs.c()
	source := c.EffectiveAuthSource()

	p := r.Packet
	userName := rfc2865.UserName_GetString(p)
	userPassword := rfc2865.UserPassword_GetString(p)
	remoteAddr := getRemoteAddr(r)

	rw := &recordingWriter{ResponseWriter: w}
	defer func() {
		result := rw.authResult()
		observeAuth(start, source, result)
		// local 认证源由 authLocalUser 按失败原因逐条记录；
		// 这里补齐 device / radius / ldap / http 认证源的成功与失败日志。
		if source != AuthSourceLocal {
			rs.logAuthResult(userName, result, source, remoteAddr, p, c)
		}
	}()

	ctx, cancel := context.WithTimeout(rs.ctx, time.Duration(c.AuthTimeout)*time.Second)
	defer cancel()

	logger.Infof("[RADIUS AUTH] recv from %s user=%s pap=%v auth_source=%s",
		remoteAddr, userName, userPassword != "", c.EffectiveAuthSource())

	// 按认证源分派：
	//   device（默认）= devices 表 + CA 解密（设备接入凭证）
	//   local       = local_users 表 + CA 解密（本地 RADIUS 用户）
	//   radius/ldap/http = 转发外部
	switch c.EffectiveAuthSource() {
	case AuthSourceRadius:
		rs.proxyAuth(rw, p)
		return
	case AuthSourceLDAP:
		rs.forwardLDAPAuth(ctx, rw, p, userName, remoteAddr)
		return
	case AuthSourceHTTP:
		rs.forwardHTTPAuth(ctx, rw, p, userName, remoteAddr)
		return
	case AuthSourceLocal:
		rs.authLocalUser(rw, p, userName, userPassword, remoteAddr)
		return
	case AuthSourceDevice:
		// fallthrough 到下面的 devices 表校验
		_ = ctx
	default:
		_ = ctx
	}

	// 校验必填字段（PAP）
	if userName == "" || userPassword == "" {
		logger.Warnf("[RADIUS AUTH] reject: empty username or password from %s", remoteAddr)
		rw.Write(p.Response(radius.CodeAccessReject))
		return
	}

	if rs.deviceAuth == nil {
		logger.Warnf("[RADIUS AUTH] reject: device authenticator not configured user=%s", userName)
		rw.Write(p.Response(radius.CodeAccessReject))
		return
	}
	device, found, err := rs.deviceAuth.GetDeviceByUserName(userName)
	if err != nil {
		logger.Errorf("[RADIUS AUTH] query device failed: user=%s err=%v", userName, err)
		rw.Write(p.Response(radius.CodeAccessReject))
		return
	}
	if !found || device == nil {
		logger.Warnf("[RADIUS AUTH] reject: device not found by user_name user=%s", userName)
		rw.Write(p.Response(radius.CodeAccessReject))
		return
	}

	rs.authDevice(rw, p, device, userName, userPassword, remoteAddr)
}

// logAuthResult 记录一次非 local 认证源的认证结果到登录日志表，
// 使管理端「本地用户 → 登录日志」同样能看到上游/设备认证的成功与失败。
// msg 形如 "ldap_accept" / "radius_reject" / "http_error"，便于区分来源与结果。
func (rs *RadiusServer) logAuthResult(userName, result, source, remoteAddr string,
	p *radius.Packet, c *Config) {
	if rs.localRepo == nil || userName == "" {
		return
	}
	online := result == "accept"
	userIP := framedIP(p)
	log := &models.LocalUserLoginLog{
		Username: userName,
		Success:  online,
		Event:    "auth",
		SourceIP: firstNonEmpty(remoteAddr, userIP),
		UserIP:   userIP,
		MAC:      rfc2865.CallingStationID_GetString(p),
		NASIP:    nasIP(p, c),
		NASID:    rfc2865.NASIdentifier_GetString(p),
		Msg:      source + "_" + result,
	}
	if online {
		now := time.Now()
		log.OnlineAt = &now
	}
	_ = rs.localRepo.AddLoginLog(log)
}

// logConcurrencyKick 认证放行时按并发上限判定「下线最早会话」策略将踢除的会话，
// 并写入登录日志（设备侧实际执行踢人，这里按同一策略与中心在线表记录事件）。
// 仅当 max_online > 0 且策略为 1（下线最早）时记录；无在线会话可踢时不记录。
func (rs *RadiusServer) logConcurrencyKick(userName string, maxOnline, policy uint32,
	nasIPAddr, nasID string) {
	if rs.localRepo == nil || rs.acctRepo == nil || userName == "" ||
		maxOnline == 0 || policy != 1 {
		return
	}
	sessions, err := rs.acctRepo.ListActiveByUsername(userName)
	if err != nil {
		logger.Warnf("[RADIUS AUTH] list active sessions for concurrency check failed: user=%s err=%v",
			userName, err)
		return
	}
	online := len(sessions)
	if online < int(maxOnline) {
		return
	}
	kick := online - int(maxOnline) + 1
	if kick > online {
		kick = online
	}
	for i := 0; i < kick; i++ {
		s := sessions[i]
		now := time.Now()
		onlineAt := s.AcctStartTime
		onlineSecs := int64(now.Sub(onlineAt).Seconds())
		if onlineSecs < 0 {
			onlineSecs = 0
		}
		_ = rs.localRepo.AddLoginLog(&models.LocalUserLoginLog{
			Username:      userName,
			Success:       true,
			Event:         "force_offline",
			SourceIP:      firstNonEmpty(s.FramedIPAddress, nasIPAddr),
			UserIP:        s.FramedIPAddress,
			MAC:           s.CallingStationID,
			AcctSessionID: s.AcctSessionID,
			OnlineAt:      &onlineAt,
			OfflineAt:     &now,
			OnlineSeconds: onlineSecs,
			NASIP:         nasIPAddr,
			NASID:         nasID,
			Msg: fmt.Sprintf("force_offline_by_concurrency: session=%s ip=%s online=%d max=%d",
				s.AcctSessionID, s.FramedIPAddress, online, maxOnline),
		})
	}
}

// authDevice 设备级认证：库中 password 为 CA 公钥加密密文，私钥解密后比对
func (rs *RadiusServer) authDevice(w radius.ResponseWriter, p *radius.Packet,
	device *models.Device, userName, userPassword, remoteAddr string) {

	caSvc := ca.Get()
	if caSvc == nil {
		logger.Errorf("[RADIUS AUTH] CA service not available, cannot decrypt stored password")
		w.Write(p.Response(radius.CodeAccessReject))
		return
	}
	decrypted, err := caSvc.Decrypt(device.Password)
	if err != nil {
		logger.Errorf("[RADIUS AUTH] decrypt stored password failed: user=%s err=%v", userName, err)
		w.Write(p.Response(radius.CodeAccessReject))
		return
	}
	if string(decrypted) != userPassword {
		logger.Warnf("[RADIUS AUTH] reject: device credentials mismatch user=%s", userName)
		w.Write(p.Response(radius.CodeAccessReject))
		return
	}
	if device.Status == "offline" {
		logger.Warnf("[RADIUS AUTH] reject: device offline user=%s", userName)
		w.Write(p.Response(radius.CodeAccessReject))
		return
	}
	logger.Infof("[RADIUS AUTH] accept (device-level): device_id=%s user=%s", device.DeviceID, userName)
	w.Write(p.Response(radius.CodeAccessAccept))
}

// authLocalUser 本地用户认证：查 local_users 表，CA 解密密码，写登录日志。
// 与 authDevice 完全独立——LocalUser 由管理员在「认证源管理 → 本地用户」TAB 创建，
// Device 是设备接入平台的凭证，两者职责不同。
func (rs *RadiusServer) authLocalUser(w radius.ResponseWriter, p *radius.Packet,
	userName, userPassword, remoteAddr string) {

	if rs.localRepo == nil {
		logger.Warnf("[RADIUS AUTH] reject (local): local user repo not configured user=%s", userName)
		w.Write(p.Response(radius.CodeAccessReject))
		return
	}

	c := rs.c()
	nasIP := nasIP(p, c)
	nasID := rfc2865.NASIdentifier_GetString(p)
	framed := framedIP(p)
	mac := rfc2865.CallingStationID_GetString(p)
	logResult := func(success bool, msg string) {
		log := &models.LocalUserLoginLog{
			Username: userName, Success: success,
			Event:    "auth",
			SourceIP: firstNonEmpty(remoteAddr, framed), UserIP: framed, MAC: mac,
			NASIP: nasIP, NASID: nasID, Msg: msg,
		}
		if success {
			now := time.Now()
			log.OnlineAt = &now
		}
		_ = rs.localRepo.AddLoginLog(log)
	}

	if userName == "" || userPassword == "" {
		logger.Warnf("[RADIUS AUTH] reject (local): empty username/password from %s", remoteAddr)
		logResult(false, "empty_credentials")
		w.Write(p.Response(radius.CodeAccessReject))
		return
	}

	localUser, found, err := rs.localRepo.GetByUsername(userName)
	if err != nil {
		logger.Errorf("[RADIUS AUTH] local user query failed: user=%s err=%v", userName, err)
		logResult(false, "query_failed")
		w.Write(p.Response(radius.CodeAccessReject))
		return
	}
	if !found || localUser == nil {
		logger.Warnf("[RADIUS AUTH] reject (local): user not found user=%s", userName)
		logResult(false, "not_found")
		w.Write(p.Response(radius.CodeAccessReject))
		return
	}
	if localUser.Status != "active" {
		logger.Warnf("[RADIUS AUTH] reject (local): disabled user=%s", userName)
		logResult(false, "disabled")
		w.Write(p.Response(radius.CodeAccessReject))
		return
	}

	caSvc := ca.Get()
	if caSvc == nil {
		logger.Errorf("[RADIUS AUTH] reject (local): CA service not available")
		logResult(false, "ca_unavailable")
		w.Write(p.Response(radius.CodeAccessReject))
		return
	}
	decrypted, err := caSvc.Decrypt(localUser.Password)
	if err != nil {
		logger.Errorf("[RADIUS AUTH] reject (local): decrypt failed user=%s err=%v", userName, err)
		logResult(false, "decrypt_failed")
		w.Write(p.Response(radius.CodeAccessReject))
		return
	}
	if string(decrypted) != userPassword {
		logger.Warnf("[RADIUS AUTH] reject (local): credentials mismatch user=%s", userName)
		logResult(false, "password_mismatch")
		w.Write(p.Response(radius.CodeAccessReject))
		return
	}

	_ = rs.localRepo.TouchLastLogin(localUser.ID, firstNonEmpty(framed, nasIP, remoteAddr))
	logResult(true, "accept")
	// 并发上限 + 下线最早会话：设备将踢除最早会话，按中心在线表补记被踢事件。
	rs.logConcurrencyKick(userName, localUser.MaxOnline, localUser.OnlineConflictPolicy, nasIP, nasID)
	logger.Infof("[RADIUS AUTH] accept (local): user=%s nas_ip=%s", userName, nasIP)

	// 认证通过后下发该用户的网络策略（速率 / 流量配额 / 在线时长），
	// 由设备侧 webauthd 解析并强制执行；未配置策略时回包与改造前一致。
	reply := p.Response(radius.CodeAccessAccept)
	applyLocalUserAttributes(reply, localUser)
	w.Write(reply)
}

// firstNonEmpty 返回第一个非空字符串
func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}
