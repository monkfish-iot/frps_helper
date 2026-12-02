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

	"frps_helper/internal/metrics"
	"frps_helper/models"
	"frps_helper/pkg/logger"

	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2866"
	"layeh.com/radius/rfc2869"
)

// startAcctService 启动记账服务（按 NAS-Identifier 选择每设备独立密钥，
// 查不到设备密钥时回退全局 acct_secret，空则回退 auth_secret）
func (rs *RadiusServer) startAcctService() error {
	c := rs.c()
	addr := fmt.Sprintf("%s:%d", c.AcctListenAddr, c.AcctListenPort)

	srv := &udpRadiusServer{
		name:     "ACCT",
		addr:     addr,
		kind:     secretKindAcct,
		handler:  radius.HandlerFunc(rs.handleAcct),
		wg:       &rs.wg,
		resolve:  rs.resolveDeviceSecret(secretKindAcct),
		fallback: acctFallbackSecret(c),
		candidates: func() []passwordCandidate {
			return rs.secretCandidates(rs.c())
		},
	}
	if err := srv.listenAndServe(); err != nil {
		return err
	}
	rs.acctUdp = srv

	// 启动超时清理 goroutine
	go rs.cleanupExpiredSessions(rs.ctx)
	logger.Infof("[RADIUS] acct server starting on %s (per-device secret by NAS-Identifier)", addr)
	return nil
}

// handleAcct 处理记账请求（UDP）
// Start → 建会话；Interim-Update → 更新累计值；Stop → 归档；超时 → 后台清理归档
// 统一打点：monkfish_frps_helper_radius_acct_requests_total{stage,result} 与耗时。
func (rs *RadiusServer) handleAcct(w radius.ResponseWriter, r *radius.Request) {
	start := time.Now()
	stage := "unknown"
	rw := &recordingWriter{ResponseWriter: w}
	defer func() {
		observeAcct(start, stage, rw.acctResult())
	}()

	_, cancel := context.WithTimeout(rs.ctx, time.Duration(rs.c().AcctTimeout)*time.Second)
	defer cancel()

	p := r.Packet
	statusType := rfc2866.AcctStatusType_Get(p)
	statusTypeStr := rfc2866.AcctStatusType_Strings[statusType]
	switch statusTypeStr {
	case "Start", "Interim-Update", "Stop":
		stage = statusTypeStr
	}
	userName := rfc2865.UserName_GetString(p)
	acctSessionID := rfc2866.AcctSessionID_GetString(p)
	nasIdentifier := rfc2865.NASIdentifier_GetString(p)
	calledStationID := rfc2865.CalledStationID_GetString(p)
	callingStationID := rfc2865.CallingStationID_GetString(p)
	framedIP := rfc2865.FramedIPAddress_Get(p).String()
	sessionTime := int64(rfc2866.AcctSessionTime_Get(p))
	inputOctets := gigawordsToBytes(uint32(rfc2866.AcctInputOctets_Get(p)), uint32(rfc2869.AcctInputGigawords_Get(p)))
	outputOctets := gigawordsToBytes(uint32(rfc2866.AcctOutputOctets_Get(p)), uint32(rfc2869.AcctOutputGigawords_Get(p)))
	terminateCause := uint32(rfc2866.AcctTerminateCause_Get(p))
	remoteAddr := getRemoteAddr(r)

	logger.Infof("[RADIUS ACCT] recv from %s status=%s user=%s session=%s nas=%s in=%d out=%d time=%d",
		remoteAddr, statusTypeStr, userName, acctSessionID, nasIdentifier,
		inputOctets, outputOctets, sessionTime)

	// 记账会话落库：本机模式用于展示/归档；上游模式同样记录，
	// 以便管理后台查看实时会话并在超时时向上游补发 Stop
	if rs.acctRepo == nil {
		logger.Errorf("[RADIUS ACCT] acct repo not configured")
		rs.afterAcctLocal(rw, p)
		return
	}

	now := time.Now()

	switch statusTypeStr {
	case "Start":
		sess := &models.RadiusAcctSession{
			NasIdentifier:    nasIdentifier,
			AcctSessionID:    acctSessionID,
			Username:         userName,
			CallingStationID: callingStationID,
			CalledStationID:  calledStationID,
			FramedIPAddress:  framedIP,
			AcctSessionTime:  sessionTime,
			AcctInputOctets:  inputOctets,
			AcctOutputOctets: outputOctets,
			AcctStartTime:    now,
			AcctUpdateTime:   now,
		}
		created, err := rs.acctRepo.StartSession(sess)
		if err != nil {
			logger.Errorf("[RADIUS ACCT] start failed: session=%s err=%v", acctSessionID, err)
		} else if !created {
			logger.Infof("[RADIUS ACCT] start dedup (already online): session=%s", acctSessionID)
		} else {
			logger.Infof("[RADIUS ACCT] start ok: session=%s user=%s", acctSessionID, userName)
			// 上线事件写入登录日志（上线时间、用户 IP、MAC）
			rs.logSessionStart(userName, acctSessionID, nasIdentifier, nasIP(p, rs.c()),
				framedIP, callingStationID, remoteAddr, now)
		}

	case "Interim-Update":
		err := rs.acctRepo.ApplyInterim(nasIdentifier, acctSessionID,
			sessionTime, inputOctets, outputOctets, now)
		switch {
		case err == nil:
			logger.Infof("[RADIUS ACCT] interim ok: session=%s in=%d out=%d time=%d",
				acctSessionID, inputOctets, outputOctets, sessionTime)
		case err == ErrSessionNotFound:
			logger.Warnf("[RADIUS ACCT] interim for unknown session=%s (start lost or archived), skip", acctSessionID)
		default:
			logger.Errorf("[RADIUS ACCT] interim failed: session=%s err=%v", acctSessionID, err)
		}

	case "Stop":
		err := rs.acctRepo.StopSession(nasIdentifier, acctSessionID,
			sessionTime, inputOctets, outputOctets, now, terminateCause)
		switch {
		case err == nil:
			metrics.RadiusAcctSessionsCompletedTotal.Inc()
			logger.Infof("[RADIUS ACCT] stop ok: session=%s cause=%d", acctSessionID, terminateCause)
			// 下线事件写入登录日志，使超时/主动下线等可在「用户登录日志」中追溯
			rs.logSessionStop(userName, acctSessionID, nasIdentifier, nasIP(p, rs.c()),
				framedIP, callingStationID, remoteAddr, sessionTime,
				inputOctets+outputOctets, terminateCause, now)
		case err == ErrSessionNotFound:
			logger.Warnf("[RADIUS ACCT] stop for unknown session=%s (start lost or already stopped), skip", acctSessionID)
		default:
			logger.Errorf("[RADIUS ACCT] stop failed: session=%s err=%v", acctSessionID, err)
		}

	default:
		logger.Warnf("[RADIUS ACCT] unknown status type: %d", statusType)
	}

	// 本地记录完成后按认证源转发（radius 同步回传上游结果；http 异步 fire-and-forget）
	rs.afterAcctLocal(rw, p)
}

// logSessionStart 在记账 Start 建会话成功后写入一条「上线」日志，
// 记录上线时间、终端用户 IP 与 MAC，使登录日志可按会话追溯在线时段。
func (rs *RadiusServer) logSessionStart(userName, acctSessionID, nasID, nasIPAddr, framedIP, mac, remoteAddr string,
	startTime time.Time) {
	if rs.localRepo == nil || userName == "" {
		return
	}
	if err := rs.localRepo.AddLoginLog(&models.LocalUserLoginLog{
		Username:      userName,
		Success:       true,
		Event:         "online",
		SourceIP:      firstNonEmpty(remoteAddr, framedIP, nasIPAddr),
		UserIP:        framedIP,
		MAC:           mac,
		AcctSessionID: acctSessionID,
		OnlineAt:      &startTime,
		NASIP:         nasIPAddr,
		NASID:         nasID,
		Msg:           fmt.Sprintf("acct_start: ip=%s session=%s", framedIP, acctSessionID),
	}); err != nil {
		logger.Warnf("[RADIUS ACCT] write session start log failed: user=%s err=%v", userName, err)
	}
}

// logSessionStop 在记账 Stop 成功后写入一条登录日志，使「用户登录日志」可追溯下线事件。
//
// webauthd 记账报文未携带 Acct-Terminate-Cause（恒为 0），因此 cause=0 时按
// 会话时长与用量做保守推断：
//   - 用量达到用户流量配额 → data_quota_exhausted
//   - 在线时长达到会话超时上限 → session_timeout
//   - 其余（Portal 主动退出、链路掉线、管理员/并发策略踢下线）→ user_logout_or_disconnect
//
// 管理员强制下线与并发踢除另有 force_offline / force_offline_by_concurrency 记录。
func (rs *RadiusServer) logSessionStop(userName, acctSessionID, nasID, nasIPAddr, framedIP, mac, remoteAddr string,
	sessionTime, totalOctets int64, cause uint32, stopTime time.Time) {
	if rs.localRepo == nil || userName == "" {
		return
	}
	reason := terminateCauseLabel(cause)
	if reason == "" {
		reason = "user_logout_or_disconnect"
		if u, ok, err := rs.localRepo.GetByUsername(userName); err == nil && ok && u != nil {
			if u.DataQuotaMB > 0 && totalOctets >= int64(u.DataQuotaMB)*1024*1024 {
				reason = "data_quota_exhausted"
			} else if u.SessionTimeoutSec > 0 && sessionTime >= int64(u.SessionTimeoutSec)-30 {
				reason = "session_timeout"
			}
		}
	}
	msg := fmt.Sprintf("session_stop: %s duration=%ds in_out=%dB cause=%d ip=%s session=%s",
		reason, sessionTime, totalOctets, cause, framedIP, acctSessionID)
	if r := []rune(msg); len(r) > 255 {
		msg = string(r[:255])
	}
	onlineAt := stopTime.Add(-time.Duration(sessionTime) * time.Second)
	if err := rs.localRepo.AddLoginLog(&models.LocalUserLoginLog{
		Username:      userName,
		Success:       true,
		Event:         "offline",
		SourceIP:      firstNonEmpty(remoteAddr, framedIP, nasIPAddr),
		UserIP:        framedIP,
		MAC:           mac,
		AcctSessionID: acctSessionID,
		OnlineAt:      &onlineAt,
		OfflineAt:     &stopTime,
		OnlineSeconds: sessionTime,
		NASIP:         nasIPAddr,
		NASID:         nasID,
		Msg:           msg,
	}); err != nil {
		logger.Warnf("[RADIUS ACCT] write session stop log failed: user=%s err=%v", userName, err)
	}
}

// logArchivedSession 在超时会话归档后补写一条下线日志。
func (rs *RadiusServer) logArchivedSession(s *models.RadiusAcctSession, stopTime time.Time) {
	if rs.localRepo == nil || s == nil || s.Username == "" {
		return
	}
	onlineSecs := s.AcctSessionTime
	if d := int64(stopTime.Sub(s.AcctStartTime).Seconds()); d > onlineSecs {
		onlineSecs = d
	}
	onlineAt := s.AcctStartTime
	_ = rs.localRepo.AddLoginLog(&models.LocalUserLoginLog{
		Username:      s.Username,
		Success:       true,
		Event:         "offline",
		SourceIP:      firstNonEmpty(s.FramedIPAddress),
		UserIP:        s.FramedIPAddress,
		MAC:           s.CallingStationID,
		AcctSessionID: s.AcctSessionID,
		OnlineAt:      &onlineAt,
		OfflineAt:     &stopTime,
		OnlineSeconds: onlineSecs,
		NASID:         s.NasIdentifier,
		Msg: fmt.Sprintf("session_archive: server_timeout duration=%ds ip=%s session=%s",
			onlineSecs, s.FramedIPAddress, s.AcctSessionID),
	})
}

// terminateCauseLabel 映射 Acct-Terminate-Cause（RFC 2866）常见值；0/未知返回空串。
func terminateCauseLabel(cause uint32) string {
	switch cause {
	case 1:
		return "user_request"
	case 2:
		return "lost_carrier"
	case 3:
		return "lost_service"
	case 4:
		return "idle_timeout"
	case 5:
		return "session_timeout"
	case 6:
		return "admin_reset"
	case 7:
		return "admin_reboot"
	case 9:
		return "nas_error"
	case 10:
		return "nas_request"
	case 11:
		return "nas_reboot"
	case 12:
		return "port_unneeded"
	case 13:
		return "port_preempted"
	case 17:
		return "user_error"
	case 18:
		return "host_request"
	case 999:
		return "server_timeout_archive"
	}
	return ""
}

// afterAcctLocal 本地记账完成后的转发动作：
//   - radius：同步转发上游，由 proxyAcct 回传上游响应；
//   - http：配置 acct_url 时异步转发（fire-and-forget），立即回包；
//   - ldap/local：仅本地落库，直接回包。
func (rs *RadiusServer) afterAcctLocal(w radius.ResponseWriter, p *radius.Packet) {
	c := rs.c()
	switch c.EffectiveAuthSource() {
	case AuthSourceRadius:
		rs.proxyAcct(w, p)
		return
	case AuthSourceHTTP:
		if c.HTTPAcctURL != "" {
			rs.forwardHTTPAcctAsync(p)
		}
	}
	w.Write(p.Response(radius.CodeAccountingResponse))
}

// cleanupExpiredSessions 定时扫描超时会话：上游模式先补发 Accounting Stop，
// 再归档历史表并删除在线会话
func (rs *RadiusServer) cleanupExpiredSessions(ctx context.Context) {
	interval := time.Duration(rs.c().AcctCleanupInterval) * time.Second
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			threshold := time.Now().Add(-time.Duration(rs.c().AcctSessionTimeout) * time.Second)
			expired, err := rs.acctRepo.FindExpiredSessions(threshold)
			if err != nil {
				logger.Errorf("[RADIUS ACCT] find expired sessions failed: %v", err)
				continue
			}
			for i := range expired {
				stopTime := time.Now()
				// 上游模式且开启补发时，先向上游发送 Stop（内部判断开关）
				rs.sendTimeoutStop(&expired[i], stopTime)
				if err := rs.acctRepo.ArchiveSession(&expired[i], stopTime); err != nil {
					logger.Errorf("[RADIUS ACCT] archive session failed: id=%s err=%v", expired[i].ID, err)
				} else {
					logger.Infof("[RADIUS ACCT] archived expired session=%s user=%s",
						expired[i].AcctSessionID, expired[i].Username)
					// 超时归档同样视为下线，补一条下线日志（来源 IP 用终端 IP 兜底）
					rs.logArchivedSession(&expired[i], stopTime)
				}
			}
			if len(expired) > 0 {
				logger.Infof("[RADIUS ACCT] archived %d expired sessions", len(expired))
			}
		}
	}
}

// gigawordsToBytes 合并 RFC 2869 Gigawords 与 32 位 octets 属性为完整字节数
func gigawordsToBytes(octets, gigawords uint32) int64 {
	return int64(octets) + int64(gigawords)<<32
}
