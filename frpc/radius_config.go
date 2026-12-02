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
	"net"
	"net/http"
	"strconv"
	"strings"

	"frps_helper/config"
	"frps_helper/models"
	"frps_helper/pkg/logger"
)

// RadiusController RADIUS 扩展运行时控制接口（main.go 注入 radius.RadiusServer）。
// 不可用时配置仅持久化，不运行时生效。
type RadiusController interface {
	// Info 返回运行状态（开关、监听地址、running）
	Info() map[string]interface{}
	// Reconfigure 运行时应用新配置（密钥/超时热生效；开关或监听地址/端口变化整体重启）
	Reconfigure(config.RadiusConfig) error
}

// 全局 RADIUS 配置密钥长度上限（北向接口校验用）
const maxRadiusSecretLen = 128

// radiusConfigUpdateRequest 全局 RADIUS 配置更新请求。
// 指针字段区分"未传"（nil，不动原值）与"显式赋值"：
//   - 宣告地址传空串 = 回退 frpc.xfrpc_server_addr；
//   - 宣告端口传 0 = 回退对应监听端口；
//   - 监听端口/超时传 0 或负数校验失败。
type radiusConfigUpdateRequest struct {
	AuthEnable *bool `json:"auth_enable"`
	AcctEnable *bool `json:"acct_enable"`

	AuthListenAddr *string `json:"auth_listen_addr"`
	AuthListenPort *int    `json:"auth_listen_port"`
	AcctListenAddr *string `json:"acct_listen_addr"`
	AcctListenPort *int    `json:"acct_listen_port"`

	AuthSecret *string `json:"auth_secret"`
	AcctSecret *string `json:"acct_secret"`

	AuthTimeout         *int `json:"auth_timeout"`
	AcctTimeout         *int `json:"acct_timeout"`
	AcctSessionTimeout  *int `json:"acct_session_timeout"`
	AcctCleanupInterval *int `json:"acct_cleanup_interval"`

	AdvertisedServer   *string `json:"advertised_server"`
	AdvertisedAuthPort *int    `json:"advertised_auth_port"`
	AdvertisedAcctPort *int    `json:"advertised_acct_port"`

	// 认证源：local（默认）| radius | ldap | http
	AuthSource *string `json:"auth_source"`

	// 上游 RADIUS 代理转发（auth_source=radius）
	UpstreamServer        *string `json:"upstream_server"`
	UpstreamAuthPort      *int    `json:"upstream_auth_port"`
	UpstreamAcctPort      *int    `json:"upstream_acct_port"`
	UpstreamSecret        *string `json:"upstream_secret"`
	UpstreamStopOnTimeout *bool   `json:"upstream_stop_on_timeout"`

	// LDAP/AD（auth_source=ldap）
	LDAPServer       *string `json:"ldap_server"`
	LDAPPort         *int    `json:"ldap_port"`
	LDAPBindDN       *string `json:"ldap_bind_dn"`
	LDAPBindPassword *string `json:"ldap_bind_password"`
	LDAPBaseDN       *string `json:"ldap_base_dn"`
	LDAPUserFilter   *string `json:"ldap_user_filter"`
	LDAPTimeout      *int    `json:"ldap_timeout"`
	LDAPUseTLS       *bool   `json:"ldap_use_tls"`

	// HTTP(S)（auth_source=http）
	HTTPAuthURL      *string `json:"http_auth_url"`
	HTTPAcctURL      *string `json:"http_acct_url"`
	HTTPPasswordType *string `json:"http_password_type"`
	HTTPSharedSecret *string `json:"http_shared_secret"`
	HTTPTimeout      *int    `json:"http_timeout"`
	HTTPTLSVerify    *bool   `json:"http_tls_verify"`

	// 转发时强制写入的 NAS-IP-Address（非空时替换/追加）
	NASIP *string `json:"nas_ip"`
}

// handleRadiusConfig 北向全局 RADIUS 配置接口：
// GET /api/v1/config/radius  查看配置与运行状态
// PUT /api/v1/config/radius  修改配置（持久化到 radius_configs 表 + 运行时生效）
func (s *Server) handleRadiusConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.handleGetRadiusConfig(w)
	case http.MethodPut, http.MethodPost:
		s.handlePutRadiusConfig(w, r)
	default:
		s.writeDeviceResp(w, codeBadParam, "method not allowed", nil)
	}
}

// currentRadiusConfig 读取全局 RADIUS 配置：DB（radius_configs 单行表，覆盖层）优先；
// 表为空或查询失败时回退内存中的文件默认层（启动时已按同规则解析进 config.Cfg）。
func (s *Server) currentRadiusConfig() (config.RadiusConfig, bool) {
	if s.db != nil {
		if m, err := models.LoadRadiusConfig(s.db); err == nil && m != nil {
			return m.ToConfig(), true
		}
	}
	if cfg := config.Get(); cfg != nil {
		return cfg.Radius, true
	}
	return config.RadiusConfig{}, false
}

func (s *Server) handleGetRadiusConfig(w http.ResponseWriter) {
	rad, ok := s.currentRadiusConfig()
	if !ok {
		s.writeDeviceResp(w, codeInternal, "global config not loaded", nil)
		return
	}
	logger.Infof("[FRPC RADIUS] queried global radius config")
	s.writeDeviceResp(w, codeOK, "ok", s.radiusConfigResp(rad))
}

// radiusConfigResp 组装配置响应（含宣告生效值与 RADIUS 运行状态）
func (s *Server) radiusConfigResp(rad config.RadiusConfig) map[string]interface{} {
	s.cfgMu.RLock()
	xfrpcAddr := s.config.XfrpcServerAddr
	s.cfgMu.RUnlock()

	// 宣告生效值（含回退逻辑，join 时实际使用；端口为 0 时按运行时默认值展示）
	effAuthPort := rad.AdvertisedAuthPortVal()
	if effAuthPort == 0 {
		effAuthPort = 8812
	}
	effAcctPort := rad.AdvertisedAcctPortVal()
	if effAcctPort == 0 {
		effAcctPort = 8813
	}

	resp := map[string]interface{}{
		"auth_enable":              rad.AuthEnable,
		"acct_enable":              rad.AcctEnable,
		"auth_listen_addr":         rad.AuthListenAddr,
		"auth_listen_port":         rad.AuthListenPort,
		"acct_listen_addr":         rad.AcctListenAddr,
		"acct_listen_port":         rad.AcctListenPort,
		"auth_secret":              rad.AuthSecret,
		"acct_secret":              rad.AcctSecret,
		"auth_timeout":             rad.AuthTimeout,
		"acct_timeout":             rad.AcctTimeout,
		"acct_session_timeout":     rad.AcctSessionTimeout,
		"acct_cleanup_interval":    rad.AcctCleanupInterval,
		"advertised_server":        rad.AdvertisedServer,
		"advertised_auth_port":     rad.AdvertisedAuthPort,
		"advertised_acct_port":     rad.AdvertisedAcctPort,
		"auth_source":              rad.EffectiveAuthSource(),
		"upstream_server":          rad.UpstreamServer,
		"upstream_auth_port":       rad.UpstreamAuthPort,
		"upstream_acct_port":       rad.UpstreamAcctPort,
		"upstream_secret":          rad.UpstreamSecret,
		"upstream_stop_on_timeout": rad.UpstreamStopOnTimeoutVal(),
		"ldap_server":              rad.LDAPServer,
		"ldap_port":                rad.LDAPPort,
		"ldap_bind_dn":             rad.LDAPBindDN,
		"ldap_bind_password":       rad.LDAPBindPassword,
		"ldap_base_dn":             rad.LDAPBaseDN,
		"ldap_user_filter":         rad.LDAPUserFilter,
		"ldap_timeout":             rad.LDAPTimeout,
		"ldap_use_tls":             rad.LDAPUseTLS,
		"http_auth_url":            rad.HTTPAuthURL,
		"http_acct_url":            rad.HTTPAcctURL,
		"http_password_type":       rad.HTTPPasswordType,
		"http_shared_secret":       rad.HTTPSharedSecret,
		"http_timeout":             rad.HTTPTimeout,
		"http_tls_verify":          rad.HTTPTLSVerify,
		"nas_ip":                   rad.NASIP,
		"effective_server":         rad.AdvertisedServerVal(xfrpcAddr),
		"effective_auth_port":      effAuthPort,
		"effective_acct_port":      effAcctPort,
	}
	if rc := s.getRadiusCtl(); rc != nil {
		resp["runtime"] = rc.Info()
	}
	return resp
}

func (s *Server) handlePutRadiusConfig(w http.ResponseWriter, r *http.Request) {
	var req radiusConfigUpdateRequest
	if err := decodeJSON(r, &req); err != nil {
		s.writeDeviceResp(w, codeBadParam, "invalid JSON: "+err.Error(), nil)
		return
	}
	cur, ok := s.currentRadiusConfig()
	if !ok {
		s.writeDeviceResp(w, codeInternal, "global config not loaded", nil)
		return
	}
	next := cur

	bad := func(msg string) {
		s.writeDeviceResp(w, codeBadParam, msg, nil)
	}

	if req.AuthEnable != nil {
		next.AuthEnable = *req.AuthEnable
	}
	if req.AcctEnable != nil {
		next.AcctEnable = *req.AcctEnable
	}

	if req.AuthListenAddr != nil {
		v := strings.TrimSpace(*req.AuthListenAddr)
		if v == "" {
			bad("auth_listen_addr cannot be empty")
			return
		}
		next.AuthListenAddr = v
	}
	if req.AcctListenAddr != nil {
		v := strings.TrimSpace(*req.AcctListenAddr)
		if v == "" {
			bad("acct_listen_addr cannot be empty")
			return
		}
		next.AcctListenAddr = v
	}
	if req.AuthListenPort != nil {
		if *req.AuthListenPort < 1 || *req.AuthListenPort > 65535 {
			bad("invalid auth_listen_port (1-65535)")
			return
		}
		next.AuthListenPort = *req.AuthListenPort
	}
	if req.AcctListenPort != nil {
		if *req.AcctListenPort < 1 || *req.AcctListenPort > 65535 {
			bad("invalid acct_listen_port (1-65535)")
			return
		}
		next.AcctListenPort = *req.AcctListenPort
	}

	if req.AuthSecret != nil {
		if len(*req.AuthSecret) > maxRadiusSecretLen {
			bad("auth_secret too long (max 128)")
			return
		}
		next.AuthSecret = *req.AuthSecret
	}
	if req.AcctSecret != nil {
		if len(*req.AcctSecret) > maxRadiusSecretLen {
			bad("acct_secret too long (max 128)")
			return
		}
		next.AcctSecret = *req.AcctSecret
	}

	if req.AuthTimeout != nil {
		if *req.AuthTimeout < 1 || *req.AuthTimeout > 3600 {
			bad("invalid auth_timeout (1-3600)")
			return
		}
		next.AuthTimeout = *req.AuthTimeout
	}
	if req.AcctTimeout != nil {
		if *req.AcctTimeout < 1 || *req.AcctTimeout > 3600 {
			bad("invalid acct_timeout (1-3600)")
			return
		}
		next.AcctTimeout = *req.AcctTimeout
	}
	if req.AcctSessionTimeout != nil {
		if *req.AcctSessionTimeout < 1 || *req.AcctSessionTimeout > 86400 {
			bad("invalid acct_session_timeout (1-86400)")
			return
		}
		next.AcctSessionTimeout = *req.AcctSessionTimeout
	}
	if req.AcctCleanupInterval != nil {
		if *req.AcctCleanupInterval < 1 || *req.AcctCleanupInterval > 86400 {
			bad("invalid acct_cleanup_interval (1-86400)")
			return
		}
		next.AcctCleanupInterval = *req.AcctCleanupInterval
	}

	if req.AdvertisedServer != nil {
		// 空串 = 回退 frpc.xfrpc_server_addr
		next.AdvertisedServer = strings.TrimSpace(*req.AdvertisedServer)
	}
	if req.AdvertisedAuthPort != nil {
		if *req.AdvertisedAuthPort < 0 || *req.AdvertisedAuthPort > 65535 {
			bad("invalid advertised_auth_port (0-65535, 0=fallback)")
			return
		}
		next.AdvertisedAuthPort = *req.AdvertisedAuthPort
	}
	if req.AdvertisedAcctPort != nil {
		if *req.AdvertisedAcctPort < 0 || *req.AdvertisedAcctPort > 65535 {
			bad("invalid advertised_acct_port (0-65535, 0=fallback)")
			return
		}
		next.AdvertisedAcctPort = *req.AdvertisedAcctPort
	}

	if req.AuthSource != nil {
		v := strings.ToLower(strings.TrimSpace(*req.AuthSource))
		switch v {
		case "", "device", "local", "radius", "ldap", "http":
			if v == "" {
				v = "device"
			}
			next.AuthSource = v
		default:
			bad("invalid auth_source (device|local|radius|ldap|http)")
			return
		}
	}
	if req.UpstreamServer != nil {
		next.UpstreamServer = strings.TrimSpace(*req.UpstreamServer)
	}
	if req.UpstreamAuthPort != nil {
		if *req.UpstreamAuthPort < 0 || *req.UpstreamAuthPort > 65535 {
			bad("invalid upstream_auth_port (0-65535, 0=default 1812)")
			return
		}
		next.UpstreamAuthPort = *req.UpstreamAuthPort
	}
	if req.UpstreamAcctPort != nil {
		if *req.UpstreamAcctPort < 0 || *req.UpstreamAcctPort > 65535 {
			bad("invalid upstream_acct_port (0-65535, 0=default 1813)")
			return
		}
		next.UpstreamAcctPort = *req.UpstreamAcctPort
	}
	if req.UpstreamSecret != nil {
		if len(*req.UpstreamSecret) > maxRadiusSecretLen {
			bad("upstream_secret too long (max 128)")
			return
		}
		next.UpstreamSecret = *req.UpstreamSecret
	}
	if req.UpstreamStopOnTimeout != nil {
		v := *req.UpstreamStopOnTimeout
		next.UpstreamStopOnTimeout = &v
	}
	if req.LDAPServer != nil {
		next.LDAPServer = strings.TrimSpace(*req.LDAPServer)
	}
	if req.LDAPPort != nil {
		if *req.LDAPPort < 0 || *req.LDAPPort > 65535 {
			bad("invalid ldap_port (0-65535, 0=default 389)")
			return
		}
		next.LDAPPort = *req.LDAPPort
	}
	if req.LDAPBindDN != nil {
		next.LDAPBindDN = strings.TrimSpace(*req.LDAPBindDN)
	}
	if req.LDAPBindPassword != nil {
		if len(*req.LDAPBindPassword) > 255 {
			bad("ldap_bind_password too long (max 255)")
			return
		}
		next.LDAPBindPassword = *req.LDAPBindPassword
	}
	if req.LDAPBaseDN != nil {
		next.LDAPBaseDN = strings.TrimSpace(*req.LDAPBaseDN)
	}
	if req.LDAPUserFilter != nil {
		next.LDAPUserFilter = strings.TrimSpace(*req.LDAPUserFilter)
	}
	if req.LDAPTimeout != nil {
		if *req.LDAPTimeout < 0 || *req.LDAPTimeout > 60 {
			bad("invalid ldap_timeout (0-60, 0=default 5)")
			return
		}
		next.LDAPTimeout = *req.LDAPTimeout
	}
	if req.LDAPUseTLS != nil {
		next.LDAPUseTLS = *req.LDAPUseTLS
	}
	if req.HTTPAuthURL != nil {
		v := strings.TrimSpace(*req.HTTPAuthURL)
		if v != "" && (!strings.HasPrefix(v, "http://") && !strings.HasPrefix(v, "https://")) {
			bad("invalid http_auth_url (must start with http:// or https://)")
			return
		}
		next.HTTPAuthURL = v
	}
	if req.HTTPAcctURL != nil {
		v := strings.TrimSpace(*req.HTTPAcctURL)
		if v != "" && (!strings.HasPrefix(v, "http://") && !strings.HasPrefix(v, "https://")) {
			bad("invalid http_acct_url (must start with http:// or https://)")
			return
		}
		next.HTTPAcctURL = v
	}
	if req.HTTPPasswordType != nil {
		v := strings.ToLower(strings.TrimSpace(*req.HTTPPasswordType))
		switch v {
		case "", "plain", "md5":
			if v == "" {
				v = "plain"
			}
			next.HTTPPasswordType = v
		default:
			bad("invalid http_password_type (plain|md5)")
			return
		}
	}
	if req.HTTPSharedSecret != nil {
		if len(*req.HTTPSharedSecret) > maxRadiusSecretLen {
			bad("http_shared_secret too long (max 128)")
			return
		}
		next.HTTPSharedSecret = *req.HTTPSharedSecret
	}
	if req.HTTPTimeout != nil {
		if *req.HTTPTimeout < 0 || *req.HTTPTimeout > 60 {
			bad("invalid http_timeout (0-60, 0=default 5)")
			return
		}
		next.HTTPTimeout = *req.HTTPTimeout
	}
	if req.HTTPTLSVerify != nil {
		next.HTTPTLSVerify = *req.HTTPTLSVerify
	}
	if req.NASIP != nil {
		v := strings.TrimSpace(*req.NASIP)
		if v != "" && net.ParseIP(v) == nil {
			bad("invalid nas_ip (must be a valid IPv4/IPv6 address or empty)")
			return
		}
		next.NASIP = v
	}

	// 按认证源校验条件必填
	switch next.EffectiveAuthSource() {
	case "radius":
		if next.UpstreamServer == "" {
			bad("upstream_server is required when auth_source=radius")
			return
		}
		if next.UpstreamSecret == "" {
			bad("upstream_secret is required when auth_source=radius")
			return
		}
	case "ldap":
		if next.LDAPServer == "" {
			bad("ldap_server is required when auth_source=ldap")
			return
		}
		if next.LDAPBaseDN == "" {
			bad("ldap_base_dn is required when auth_source=ldap")
			return
		}
	case "http":
		if next.HTTPAuthURL == "" {
			bad("http_auth_url is required when auth_source=http")
			return
		}
	}

	// 1) 持久化到 DB（radius_configs 单行表，覆盖层）并同步内存默认层。
	//    不再写回 config.yaml；文件 radius 段仅作首次启动种子与回退默认值。
	if err := models.SaveRadiusConfig(s.db, next); err != nil {
		logger.Errorf("[FRPC RADIUS] persist radius config to db failed: %v", err)
		s.writeDeviceResp(w, codeInternal, "persist config failed: "+err.Error(), nil)
		return
	}
	config.SetRadius(next)
	logger.Infof("[FRPC RADIUS] radius config updated (persisted to db): auth=%v acct=%v auth_source=%s",
		next.AuthEnable, next.AcctEnable, next.EffectiveAuthSource())

	// 2) join 宣告参数同步到 frpc 运行时
	s.applyRadiusRuntime(next)

	// 3) RADIUS 服务运行时生效
	if rc := s.getRadiusCtl(); rc != nil {
		if err := rc.Reconfigure(next); err != nil {
			logger.Errorf("[FRPC RADIUS] runtime reconfigure failed: %v", err)
			s.writeDeviceResp(w, codeInternal,
				"config persisted but runtime apply failed: "+err.Error(), nil)
			return
		}
	} else {
		logger.Warn("[FRPC RADIUS] radius controller not installed, config persisted only")
	}

	s.writeDeviceResp(w, codeOK, "ok", s.radiusConfigResp(next))
}

// getRadiusCtl 读取注入的 RADIUS 运行时控制器（可为 nil）
func (s *Server) getRadiusCtl() RadiusController {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return s.radiusCtl
}

// handleDeviceRadiusList 北向批量查询每设备 RADIUS 参数（含密钥，供管理后台展示）：
// GET /api/v1/devices/radius?page=&page_size=&keyword=
// 密钥在设备列表接口中被隐藏（json:"-"），仅在此接口透出。
func (s *Server) handleDeviceRadiusList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.writeDeviceResp(w, codeBadParam, "method not allowed", nil)
		return
	}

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

	dbq := s.db.Model(&models.Device{}).Where("deleted_at IS NULL")
	keyword := strings.TrimSpace(q.Get("keyword"))
	if keyword != "" {
		kw := "%" + keyword + "%"
		dbq = dbq.Where("(device_id LIKE ? OR device_name LIKE ? OR mac_address LIKE ?)", kw, kw, kw)
	}

	var total int64
	if err := dbq.Count(&total).Error; err != nil {
		logger.Errorf("[FRPC RADIUS] list count failed: %v", err)
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}
	var items []models.Device
	if err := dbq.Order("id DESC").
		Offset((page - 1) * pageSize).
		Limit(pageSize).
		Find(&items).Error; err != nil {
		logger.Errorf("[FRPC RADIUS] list failed: %v", err)
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}

	list := make([]map[string]interface{}, 0, len(items))
	for i := range items {
		list = append(list, radDeviceResp(&items[i]))
	}

	logger.Infof("[FRPC RADIUS] list device radius: total=%d page=%d page_size=%d keyword=%s",
		total, page, pageSize, keyword)
	s.writeDeviceResp(w, codeOK, "ok", map[string]interface{}{
		"total":     total,
		"page":      page,
		"page_size": pageSize,
		"items":     list,
	})
}

// applyRadiusRuntime 将全局 RADIUS 配置同步到 frpc 运行时
// （join 时填充每设备 RADIUS 参数使用；端口/地址含回退逻辑）
func (s *Server) applyRadiusRuntime(rad config.RadiusConfig) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	s.config.RadiusAuthEnabled = rad.AuthEnable
	s.config.RadiusAcctEnabled = rad.AcctEnable
	s.config.RadiusAdvertisedServer = rad.AdvertisedServerVal(s.config.XfrpcServerAddr)
	s.config.RadiusAdvertisedAuthPort = rad.AdvertisedAuthPortVal()
	s.config.RadiusAdvertisedAcctPort = rad.AdvertisedAcctPortVal()
}

// handleRadiusSessions 北向查询当前活跃记账会话（Start 已记录、尚未 Stop/超时归档）：
// GET /api/v1/radius/sessions?page=&page_size=&keyword=
// 本机与上游代理模式均落库，管理后台据此展示实时会话。
func (s *Server) handleRadiusSessions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.writeDeviceResp(w, codeBadParam, "method not allowed", nil)
		return
	}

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

	dbq := s.db.Model(&models.RadiusAcctSession{})
	keyword := strings.TrimSpace(q.Get("keyword"))
	if keyword != "" {
		kw := "%" + keyword + "%"
		dbq = dbq.Where("(username LIKE ? OR acct_session_id LIKE ? OR nas_identifier LIKE ?)", kw, kw, kw)
	}

	var total int64
	if err := dbq.Count(&total).Error; err != nil {
		logger.Errorf("[FRPC RADIUS] count sessions failed: %v", err)
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}
	var items []models.RadiusAcctSession
	if err := dbq.Order("acct_update_time DESC").
		Offset((page - 1) * pageSize).
		Limit(pageSize).
		Find(&items).Error; err != nil {
		logger.Errorf("[FRPC RADIUS] list sessions failed: %v", err)
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}

	list := make([]map[string]interface{}, 0, len(items))
	for i := range items {
		sess := &items[i]
		list = append(list, map[string]interface{}{
			"acct_session_id":    sess.AcctSessionID,
			"nas_identifier":     sess.NasIdentifier,
			"username":           sess.Username,
			"calling_station_id": sess.CallingStationID,
			"called_station_id":  sess.CalledStationID,
			"framed_ip_address":  sess.FramedIPAddress,
			"acct_session_time":  sess.AcctSessionTime,
			"acct_input_octets":  sess.AcctInputOctets,
			"acct_output_octets": sess.AcctOutputOctets,
			"acct_start_time":    sess.AcctStartTime,
			"acct_update_time":   sess.AcctUpdateTime,
		})
	}

	logger.Infof("[FRPC RADIUS] list sessions: total=%d page=%d page_size=%d keyword=%s",
		total, page, pageSize, keyword)
	s.writeDeviceResp(w, codeOK, "ok", map[string]interface{}{
		"total":     total,
		"page":      page,
		"page_size": pageSize,
		"items":     list,
	})
}
