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
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"frps_helper/internal/metrics"
	"frps_helper/models"
	"frps_helper/pkg/ca"
	"frps_helper/pkg/logger"
	"frps_helper/pkg/util"
	"frps_helper/wifiagent"
)

// 设备查询默认分页参数
const (
	defaultPageSize = 20
	maxPageSize     = 100
	// defaultTenantOrgID 单租户/未绑定设备的默认租户标识。
	defaultTenantOrgID = "default"
)

// startManageServer 启动独立管理服务器（HTTPS）。
// 仅暴露管理接口，与设备对接接口（6999）物理隔离。
// 绑定地址由 frpc.manage_bind 决定（默认 127.0.0.1），
// 并强制校验来源 IP 白名单 frpc.manage_whitelist（默认 127.0.0.1）。
func (s *Server) startManageServer(ctx context.Context) error {
	// /metrics 端点：独立 mux + 硬编码 localhost-only ACL，
	// 不继承 manage_whitelist 的宽配置（访问控制见设计方案 NFR-1）。
	metricsMux := http.NewServeMux()
	metricsMux.Handle("/metrics", metrics.Handler(s))
	metricsACL := newIPACL([]string{"127.0.0.1", "::1"})

	mux := http.NewServeMux()
	mux.Handle("/metrics", metricsACL.middleware(metricsMux, "metrics"))
	mux.HandleFunc("/api/v1/devices", s.handleDevices)
	mux.HandleFunc("/api/v1/devices/status", s.handleDeviceStatus)
	mux.HandleFunc("/api/v1/devices/pre-register", s.handlePreRegisterDevice)
	mux.HandleFunc("/api/v1/devices/delete", s.handleDeleteDevice)
	mux.HandleFunc("/api/v1/devices/group_tags", s.handleDeviceGroupTags)
	mux.HandleFunc("/api/v1/devices/session/", s.handleDeviceBySession)
	mux.HandleFunc("/api/v1/devices/metrics/", s.handleDeviceMetrics)
	mux.HandleFunc("/api/v1/credentials/", s.handleQueryCredential)
	mux.HandleFunc("/api/v1/config/auto_register", s.handleAutoRegisterConfig)
	// 多租户开关协商接口：常驻注册（只读），供上层管理平台启动时探测两侧开关是否一致。
	mux.HandleFunc("/api/v1/config/multitenant", s.handleMultitenantConfig)
	// 设备租户绑定接口：仅在多租户开启时注册，关闭时保持 404（开源版零差异）。
	if s.config.MultitenantEnabled {
		mux.HandleFunc("/api/v1/devices/tenant", s.handleDeviceTenant)
	}

	mux.HandleFunc("/api/v1/config/radius", s.handleRadiusConfig)
	mux.HandleFunc("/api/v1/config/snapshots", s.handleConfigSnapshots)
	mux.HandleFunc("/api/v1/config/snapshots/", s.handleConfigSnapshotByID)
	mux.HandleFunc("/api/v1/config/items", s.handleConfigItems)
	mux.HandleFunc("/api/v1/config/policy/", s.handleConfigPolicy)
	mux.HandleFunc("/api/v1/devices/radius", s.handleDeviceRadiusList)
	mux.HandleFunc("/api/v1/devices/radius/", s.handleDeviceRadius)
	mux.HandleFunc("/api/v1/radius/sessions", s.handleRadiusSessions)
	mux.HandleFunc("/api/v1/local-users", s.handleLocalUsers)
	mux.HandleFunc("/api/v1/local-users/", s.handleLocalUserByID)
	// 追加登录日志：供上层管理端记录强制下线等非认证事件
	mux.HandleFunc("/api/v1/login-logs", s.handleAddLoginLog)
	// 用户模板：本地用户可复用的一组网络策略
	mux.HandleFunc("/api/v1/user-templates", s.handleUserTemplates)
	mux.HandleFunc("/api/v1/user-templates/", s.handleUserTemplateByID)
	// 证书管理：/api/v1/certificates 与 /api/v1/certificates/{purpose}[/{action}]
	mux.HandleFunc("/api/v1/certificates", s.handleCertificates)
	mux.HandleFunc("/api/v1/certificates/", s.handleCertificates)
	mux.HandleFunc("/api/v1/system/status", s.handleSystemStatus)
	wifiagent.RegisterManage(mux, s.db)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})

	port := s.config.ManagePort
	if port <= 0 {
		port = defaultManagePort
	}
	bind := strings.TrimSpace(s.config.ManageBind)
	if bind == "" {
		bind = defaultLocalBind
	}
	addr := net.JoinHostPort(bind, strconv.Itoa(port))

	whitelist := effectiveWhitelist(s.config.ManageWhitelist)
	acl := newIPACL(whitelist)
	// 整体套 HTTP 指标（monkfish_frps_helper_http_requests_total）再套来源 IP ACL
	s.manageServer = &http.Server{Addr: addr, Handler: acl.middleware(metrics.InstrumentHandler(mux), "manage")}

	useTLS := s.config.DeviceTLS
	if useTLS && s.httpsCert.get() == nil {
		logger.Warnf("[FRPC] manage TLS enabled but no certificate available, fallback to HTTP")
		useTLS = false
	}
	if useTLS {
		// 证书由证书管理接口热替换（GetCertificate），不再绑定具体文件。
		s.manageServer.TLSConfig = s.tlsConfig()
	}

	go func() {
		if useTLS {
			logger.Infof("[FRPC] manage server starting on %s (HTTPS, whitelist=%v)", addr, whitelist)
			if err := s.manageServer.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
				logger.Errorf("[FRPC] manage server (TLS) error: %v", err)
			}
		} else {
			logger.Infof("[FRPC] manage server starting on %s (HTTP, whitelist=%v)", addr, whitelist)
			if err := s.manageServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				logger.Errorf("[FRPC] manage server error: %v", err)
			}
		}
	}()

	return nil
}

// handleDevices GET 列表(分页+条件) / POST 手动注册(批准)
func (s *Server) handleDevices(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.handleListDevices(w, r)
	case http.MethodPost:
		s.handleCreateDevice(w, r)
	default:
		s.writeDeviceResp(w, codeBadParam, "method not allowed", nil)
	}
}

// deviceStatusRequest 是上层管理端强制设置设备在线状态的请求体。
// 典型场景：固件升级下发成功后立即把设备置为离线，原因写「固件升级」。
type deviceStatusRequest struct {
	DeviceID string `json:"device_id"`
	Status   string `json:"status"`
	Reason   string `json:"reason"`
}

// handleDeviceStatus PUT /api/v1/devices/status 强制设置设备在线状态并记录原因。
// 置为 offline 时同步清空 online_since；设备重启完成重新 join/上线后由服务端自动恢复。
func (s *Server) handleDeviceStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		s.writeDeviceResp(w, codeBadParam, "method not allowed", nil)
		return
	}
	var req deviceStatusRequest
	if err := decodeJSON(r, &req); err != nil {
		s.writeDeviceResp(w, codeBadParam, "invalid JSON: "+err.Error(), nil)
		return
	}
	deviceID := strings.TrimSpace(req.DeviceID)
	if deviceID == "" {
		s.writeDeviceResp(w, codeBadParam, "device_id is required", nil)
		return
	}
	status := strings.TrimSpace(req.Status)
	switch status {
	case "online", "offline":
	default:
		s.writeDeviceResp(w, codeBadParam, "invalid status (online|offline)", nil)
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if len(reason) > 64 {
		reason = reason[:64]
	}

	dev, err := s.getDeviceByDeviceID(deviceID)
	if err != nil {
		logger.Errorf("[FRPC DEVICE] status update query error: device_id=%s err=%v", deviceID, err)
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}
	if dev == nil {
		s.writeDeviceResp(w, codeNotFound, "device not found", nil)
		return
	}

	now := time.Now()
	updates := map[string]interface{}{
		"status":        status,
		"status_reason": reason,
	}
	if status == "offline" {
		updates["online_since"] = nil
	} else {
		// 恢复在线时清空原因；仅在离线->在线时重算在线起始时间。
		updates["status_reason"] = ""
		updates["last_heartbeat"] = now
		if dev.Status != "online" || dev.OnlineSince == nil {
			updates["online_since"] = now
		}
	}
	if err := s.db.Model(&models.Device{}).
		Where("device_id = ? AND deleted_at IS NULL", deviceID).
		Updates(updates).Error; err != nil {
		logger.Errorf("[FRPC DEVICE] status update error: device_id=%s err=%v", deviceID, err)
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}
	logger.Infof("[FRPC DEVICE] status set: device_id=%s status=%s reason=%s", deviceID, status, reason)

	dev, _ = s.getDeviceByDeviceID(deviceID)
	s.writeDeviceResp(w, codeOK, "ok", dev)
}

// requestTenant 归一化请求携带的租户标识：
// 开关关闭时恒为 default（忽略请求值），开启时空值回退 default。
func (s *Server) requestTenant(tenant string) string {
	if !s.multitenantEnabled() {
		return defaultTenantOrgID
	}
	tenant = strings.TrimSpace(tenant)
	if tenant == "" {
		return defaultTenantOrgID
	}
	return tenant
}

// tenantMismatch 判断设备归属与请求租户是否不一致。
// 仅在开关开启且请求显式携带非空租户时生效；不一致统一按「设备不存在」处理，避免泄漏存在性。
func (s *Server) tenantMismatch(dev *models.Device, tenant string) bool {
	if dev == nil || !s.multitenantEnabled() {
		return false
	}
	tenant = strings.TrimSpace(tenant)
	if tenant == "" {
		return false
	}
	return dev.TenantOrgID != tenant
}

// handleMultitenantConfig GET /api/v1/config/multitenant 返回多租户开关（只读协商接口）。
func (s *Server) handleMultitenantConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.writeDeviceResp(w, codeBadParam, "method not allowed", nil)
		return
	}
	s.writeDeviceResp(w, codeOK, "ok", map[string]interface{}{
		"enabled": s.multitenantEnabled(),
	})
}

// handleListDevices 分页查询设备，支持按条件过滤
func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request) {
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

	// 多租户开启时按租户过滤；关闭时忽略租户参数，保持开源版行为。
	if s.multitenantEnabled() {
		if tenant := strings.TrimSpace(q.Get("tenant_org_id")); tenant != "" {
			dbq = dbq.Where("tenant_org_id = ?", tenant)
		}
	}

	status := strings.TrimSpace(q.Get("status"))
	if status != "" {
		dbq = dbq.Where("status = ?", status)
	}
	deviceID := strings.TrimSpace(q.Get("device_id"))
	if deviceID != "" {
		exact := strings.EqualFold(q.Get("exact"), "1") || strings.EqualFold(q.Get("exact"), "true")
		if exact {
			dbq = dbq.Where("device_id = ?", deviceID)
		} else {
			dbq = dbq.Where("device_id LIKE ?", "%"+deviceID+"%")
		}
	}
	mac := strings.TrimSpace(q.Get("mac"))
	if mac != "" {
		dbq = dbq.Where("mac_address LIKE ?", "%"+mac+"%")
	}
	model := strings.TrimSpace(q.Get("model"))
	if model != "" {
		dbq = dbq.Where("model LIKE ?", "%"+model+"%")
	}
	keyword := strings.TrimSpace(q.Get("keyword"))
	if keyword != "" {
		kw := "%" + keyword + "%"
		dbq = dbq.Where("(device_id LIKE ? OR device_name LIKE ? OR mac_address LIKE ?)", kw, kw, kw)
	}
	group := strings.TrimSpace(q.Get("group"))
	if group != "" {
		dbq = dbq.Where("group_name = ?", group)
	}

	var total int64
	if err := dbq.Count(&total).Error; err != nil {
		logger.Errorf("[FRPC DEVICE] list count failed: %v", err)
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}

	// sort 排序字段白名单，防 SQL 注入；默认 id DESC。
	orderBy := "id DESC"
	switch strings.TrimSpace(q.Get("sort")) {
	case "last_heartbeat":
		orderBy = "last_heartbeat DESC"
	case "online_since":
		orderBy = "online_since DESC"
	case "id_asc":
		orderBy = "id ASC"
	}

	var items []models.Device
	if err := dbq.Order(orderBy).
		Offset((page - 1) * pageSize).
		Limit(pageSize).
		Find(&items).Error; err != nil {
		logger.Errorf("[FRPC DEVICE] list failed: %v", err)
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}

	logger.Infof("[FRPC DEVICE] list devices: total=%d page=%d page_size=%d filters={status:%s device_id:%s mac:%s model:%s keyword:%s group:%s sort:%s}",
		total, page, pageSize, status, deviceID, mac, model, keyword, group, orderBy)

	s.writeDeviceResp(w, codeOK, "ok", map[string]interface{}{
		"total":     total,
		"page":      page,
		"page_size": pageSize,
		"items":     items,
	})
}

// handleDeviceBySession 北向按 session_id 精确查询单个设备。
// 路径风格与 /api/v1/credentials/{device_id} 一致：GET /api/v1/devices/session/{session_id}
func (s *Server) handleDeviceBySession(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.writeDeviceResp(w, codeBadParam, "method not allowed", nil)
		return
	}

	sessionID := strings.TrimPrefix(r.URL.Path, "/api/v1/devices/session/")
	sessionID = strings.Trim(strings.TrimSpace(sessionID), "/")
	if sessionID == "" {
		s.writeDeviceResp(w, codeBadParam, "session_id is required", nil)
		return
	}
	if !sessionIDPattern.MatchString(sessionID) {
		s.writeDeviceResp(w, codeBadParam, "session_id format invalid", nil)
		return
	}

	dev, err := s.getDeviceBySessionID(sessionID)
	if err != nil {
		logger.Errorf("[FRPC DEVICE] query by session DB error: session_id=%s err=%v", sessionID, err)
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}
	if dev == nil {
		s.writeDeviceResp(w, codeBadParam, "device not found by session_id", nil)
		return
	}

	logger.Infof("[FRPC DEVICE] queried device by session: session_id=%s device_id=%s", sessionID, dev.DeviceID)
	s.writeDeviceResp(w, codeOK, "ok", dev)
}

// handleQueryCredential 北向查询指定设备的明文登录账号/密码。
// 默认关闭；配置 frpc.credential_query=true 时开放。
// 可选 frpc.credential_token 作为 Bearer 令牌，非空则强制校验。
// 密码在库中为 CA 公钥加密的密文，此处用私钥解密后返回明文。
// 路径风格与其他接口一致：GET /api/v1/credentials/{device_id}
func (s *Server) handleQueryCredential(w http.ResponseWriter, r *http.Request) {
	if !s.config.CredentialQuery {
		s.writeDeviceResp(w, codeNotAuthorized, "credential query disabled", nil)
		return
	}

	// 可选 Bearer 令牌保护
	if token := s.config.CredentialToken; token != "" {
		if r.Header.Get("Authorization") != "Bearer "+token {
			s.writeDeviceResp(w, codeNotAuthorized, "unauthorized", nil)
			return
		}
	}

	deviceID := strings.TrimPrefix(r.URL.Path, "/api/v1/credentials/")
	deviceID = strings.TrimSpace(deviceID)
	if deviceID == "" {
		s.writeDeviceResp(w, codeBadParam, "device_id is required", nil)
		return
	}

	username, password, found, err := s.getDeviceCredentials(deviceID)
	if err != nil {
		logger.Errorf("[FRPC CRED] query DB error: device_id=%s err=%v", deviceID, err)
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}
	if !found {
		s.writeDeviceResp(w, codeBadParam, "device not found", nil)
		return
	}

	plain, err := ca.Get().Decrypt(password)
	if err != nil {
		logger.Errorf("[FRPC CRED] decrypt failed: device_id=%s err=%v", deviceID, err)
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}

	logger.Infof("[FRPC CRED] queried plaintext credentials: device_id=%s", deviceID)
	s.writeDeviceResp(w, codeOK, "ok", map[string]interface{}{
		"device_id": deviceID,
		"username":  username,
		"password":  string(plain),
	})
}

// preRegisterDeviceRequest 预注册设备请求（仅需 device_id）
type preRegisterDeviceRequest struct {
	DeviceID    string `json:"device_id"`
	MAC         string `json:"mac"`
	DeviceName  string `json:"device_name"`
	Model       string `json:"model"`
	TenantOrgID string `json:"tenant_org_id"`
	Group       string `json:"group"`
	Tags        string `json:"tags"`
}

// handlePreRegisterDevice 预注册设备：仅用 device_id 创建一条占位记录，
// 其余字段（mac、model、hostname、pubkey、凭证等）在设备上线 join 时自动补齐。
// 主要用于 auto_register=false 场景下，管理员提前放行指定设备。
func (s *Server) handlePreRegisterDevice(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.writeDeviceResp(w, codeBadParam, "method not allowed", nil)
		return
	}

	var req preRegisterDeviceRequest
	if err := decodeJSON(r, &req); err != nil {
		s.writeDeviceResp(w, codeBadParam, "invalid JSON: "+err.Error(), nil)
		return
	}

	deviceID := strings.TrimSpace(req.DeviceID)
	if deviceID == "" {
		s.writeDeviceResp(w, codeBadParam, "device_id is required", nil)
		return
	}

	mac := strings.ToLower(strings.TrimSpace(req.MAC))
	if mac != "" && !macPattern.MatchString(mac) {
		s.writeDeviceResp(w, codeBadParam, "mac format invalid (expected 12 lowercase hex)", nil)
		return
	}
	umac := util.StrMac2Uint64(mac)

	device, err := s.getDeviceByDeviceID(deviceID)
	if err != nil {
		logger.Errorf("[FRPC DEVICE] pre-register DB error: device_id=%s err=%v", deviceID, err)
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}
	// 多租户开启时，跨租户预注册按「设备不存在」处理。
	if s.tenantMismatch(device, req.TenantOrgID) {
		s.writeDeviceResp(w, codeBadParam, "device not found", nil)
		return
	}

	if device == nil {
		newDev := &models.Device{
			TenantOrgID:      s.requestTenant(req.TenantOrgID),
			DeviceID:         deviceID,
			DeviceName:       req.DeviceName,
			Model:            req.Model,
			Vendor:           "frpc",
			MACAddress:       mac,
			UMac:             umac,
			Class:            2,
			Status:           "offline",
			AssignmentStatus: "unassigned",
			Group:            strings.TrimSpace(req.Group),
			Tags:             strings.TrimSpace(req.Tags),
		}
		if err := s.db.Create(newDev).Error; err != nil {
			if isDuplicateKeyError(err) {
				// 并发或 umac 冲突：fallback 更新
				res := s.db.Model(&models.Device{}).
					Where("device_id = ? AND deleted_at IS NULL", deviceID).
					Updates(map[string]interface{}{
						"device_name": req.DeviceName,
						"model":       req.Model,
						"mac_address": mac,
						"umac":        umac,
					})
				if res.Error != nil {
					logger.Errorf("[FRPC DEVICE] pre-register conflict update failed: device_id=%s err=%v", deviceID, res.Error)
					s.writeDeviceResp(w, codeInternal, "internal error", nil)
					return
				}
			} else {
				logger.Errorf("[FRPC DEVICE] pre-register create failed: device_id=%s err=%v", deviceID, err)
				s.writeDeviceResp(w, codeInternal, "internal error", nil)
				return
			}
		} else {
			logger.Infof("[FRPC DEVICE] pre-registered device: device_id=%s mac=%s tenant=%s", deviceID, mac, newDev.TenantOrgID)
		}
	} else {
		// 已存在 → 仅补充可选字段，不覆盖已有凭证/状态
		updates := map[string]interface{}{}
		if req.DeviceName != "" && device.DeviceName == "" {
			updates["device_name"] = req.DeviceName
		}
		if req.Model != "" && device.Model == "" {
			updates["model"] = req.Model
		}
		if mac != "" && device.MACAddress == "" {
			updates["mac_address"] = mac
			updates["umac"] = umac
		}
		if len(updates) > 0 {
			if err := s.db.Model(&models.Device{}).
				Where("device_id = ? AND deleted_at IS NULL", deviceID).
				Updates(updates).Error; err != nil {
				logger.Errorf("[FRPC DEVICE] pre-register update failed: device_id=%s err=%v", deviceID, err)
			}
		}
		logger.Infof("[FRPC DEVICE] pre-register: device already exists: device_id=%s", deviceID)
	}

	dev, _ := s.getDeviceByDeviceID(deviceID)
	s.writeDeviceResp(w, codeOK, "ok", dev)
}

// deleteDeviceRequest 删除设备请求。
type deleteDeviceRequest struct {
	DeviceID    string `json:"device_id"`
	TenantOrgID string `json:"tenant_org_id"`
}

// handleDeleteDevice 逻辑删除设备（软删除：写 deleted_at，不物理删库）。
// 在线设备拒绝删除：其连接仍在，删除记录会让管理面与活跃会话不一致。
func (s *Server) handleDeleteDevice(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete && r.Method != http.MethodPost {
		s.writeDeviceResp(w, codeBadParam, "method not allowed", nil)
		return
	}

	var req deleteDeviceRequest
	if err := decodeJSON(r, &req); err != nil {
		s.writeDeviceResp(w, codeBadParam, "invalid JSON: "+err.Error(), nil)
		return
	}

	deviceID := strings.TrimSpace(req.DeviceID)
	if deviceID == "" {
		s.writeDeviceResp(w, codeBadParam, "device_id is required", nil)
		return
	}

	dev, err := s.getDeviceByDeviceID(deviceID)
	if err != nil {
		logger.Errorf("[FRPC DEVICE] delete query DB error: device_id=%s err=%v", deviceID, err)
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}
	if dev == nil {
		s.writeDeviceResp(w, codeBadParam, "device not found", nil)
		return
	}
	// 多租户开启时，跨租户删除按「设备不存在」处理。
	if s.tenantMismatch(dev, req.TenantOrgID) {
		s.writeDeviceResp(w, codeBadParam, "device not found", nil)
		return
	}
	if dev.Status == "online" {
		s.writeDeviceResp(w, codeBadParam, "device is online, disconnect it before delete", nil)
		return
	}

	if err := s.db.Where("device_id = ? AND deleted_at IS NULL", deviceID).
		Delete(&models.Device{}).Error; err != nil {
		logger.Errorf("[FRPC DEVICE] delete failed: device_id=%s err=%v", deviceID, err)
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}

	logger.Infof("[FRPC DEVICE] soft deleted device: device_id=%s name=%s status=%s", deviceID, dev.DeviceName, dev.Status)
	s.writeDeviceResp(w, codeOK, "ok", map[string]interface{}{
		"device_id": deviceID,
		"deleted":   true,
	})
}

// deviceTenantRequest 设备租户绑定请求。tenant_org_id 为空表示解绑回 default。
type deviceTenantRequest struct {
	DeviceID    string `json:"device_id"`
	TenantOrgID string `json:"tenant_org_id"`
}

// handleDeviceTenant PUT /api/v1/devices/tenant 设置设备所属租户。
// 仅在 multitenant.enabled=true 时注册该路由；关闭时保持 404。
func (s *Server) handleDeviceTenant(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut && r.Method != http.MethodPost {
		s.writeDeviceResp(w, codeBadParam, "method not allowed", nil)
		return
	}
	var req deviceTenantRequest
	if err := decodeJSON(r, &req); err != nil {
		s.writeDeviceResp(w, codeBadParam, "invalid JSON: "+err.Error(), nil)
		return
	}
	deviceID := strings.TrimSpace(req.DeviceID)
	if deviceID == "" {
		s.writeDeviceResp(w, codeBadParam, "device_id is required", nil)
		return
	}

	dev, err := s.getDeviceByDeviceID(deviceID)
	if err != nil {
		logger.Errorf("[FRPC DEVICE] bind tenant query error: device_id=%s err=%v", deviceID, err)
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}
	if dev == nil {
		s.writeDeviceResp(w, codeBadParam, "device not found", nil)
		return
	}

	tenant := strings.TrimSpace(req.TenantOrgID)
	if tenant == "" {
		tenant = defaultTenantOrgID
	}
	if err := s.db.Model(&models.Device{}).Where("id = ?", dev.ID).Update("tenant_org_id", tenant).Error; err != nil {
		logger.Errorf("[FRPC DEVICE] bind tenant update error: device_id=%s err=%v", deviceID, err)
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}

	logger.Infof("[FRPC DEVICE] bind tenant: device_id=%s from=%s to=%s", deviceID, dev.TenantOrgID, tenant)
	dev.TenantOrgID = tenant
	s.writeDeviceResp(w, codeOK, "ok", dev)
}

// deviceGroupTagsRequest 更新设备分组/标签请求。
// Group/Tags 允许显式置空（传 "" 即清空），因此用指针区分"未传"。
type deviceGroupTagsRequest struct {
	DeviceID    string  `json:"device_id"`
	TenantOrgID string  `json:"tenant_org_id"`
	Group       *string `json:"group"`
	Tags        *string `json:"tags"`
}

// handleDeviceGroupTags PUT /api/v1/devices/group_tags 更新设备分组与标签。
// 仅允许修改已存在设备的 group_name / tags，不触碰状态与凭证。
func (s *Server) handleDeviceGroupTags(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut && r.Method != http.MethodPost {
		s.writeDeviceResp(w, codeBadParam, "method not allowed", nil)
		return
	}
	var req deviceGroupTagsRequest
	if err := decodeJSON(r, &req); err != nil {
		s.writeDeviceResp(w, codeBadParam, "invalid JSON: "+err.Error(), nil)
		return
	}
	deviceID := strings.TrimSpace(req.DeviceID)
	if deviceID == "" {
		s.writeDeviceResp(w, codeBadParam, "device_id is required", nil)
		return
	}

	dev, err := s.getDeviceByDeviceID(deviceID)
	if err != nil {
		logger.Errorf("[FRPC DEVICE] group_tags query error: device_id=%s err=%v", deviceID, err)
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}
	if dev == nil {
		s.writeDeviceResp(w, codeBadParam, "device not found", nil)
		return
	}
	// 多租户开启时，跨租户修改按「设备不存在」处理。
	if s.tenantMismatch(dev, req.TenantOrgID) {
		s.writeDeviceResp(w, codeBadParam, "device not found", nil)
		return
	}

	updates := map[string]interface{}{}
	if req.Group != nil {
		updates["group_name"] = strings.TrimSpace(*req.Group)
	}
	if req.Tags != nil {
		updates["tags"] = strings.TrimSpace(*req.Tags)
	}
	if len(updates) == 0 {
		s.writeDeviceResp(w, codeOK, "ok", dev)
		return
	}
	if err := s.db.Model(&models.Device{}).Where("id = ?", dev.ID).Updates(updates).Error; err != nil {
		logger.Errorf("[FRPC DEVICE] group_tags update error: device_id=%s err=%v", deviceID, err)
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}

	logger.Infof("[FRPC DEVICE] group_tags updated: device_id=%s fields=%v", deviceID, updates)
	dev, _ = s.getDeviceByDeviceID(deviceID)
	s.writeDeviceResp(w, codeOK, "ok", dev)
}

// createDeviceRequest 手动注册/批准设备请求
type createDeviceRequest struct {
	DeviceID    string `json:"device_id"`
	MAC         string `json:"mac"`
	DeviceName  string `json:"device_name"`
	Model       string `json:"model"`
	Username    string `json:"username"`
	Password    string `json:"password"`
	Status      string `json:"status"`
	TenantOrgID string `json:"tenant_org_id"`
	Group       string `json:"group"`
	Tags        string `json:"tags"`
	// frpc_mode 每设备 frpc 开关：on=强制开启，off=强制不执行，auto=自动(IP对比)。
	// 指针类型区分"未传"（不动原配置）与"显式清空"（传 "auto"）。
	FrpcMode *string `json:"frpc_mode"`
}

// handleCreateDevice 手动注册/批准设备（作为加入白名单）
func (s *Server) handleCreateDevice(w http.ResponseWriter, r *http.Request) {
	var req createDeviceRequest
	if err := decodeJSON(r, &req); err != nil {
		s.writeDeviceResp(w, codeBadParam, "invalid JSON: "+err.Error(), nil)
		return
	}

	deviceID := strings.TrimSpace(req.DeviceID)
	if deviceID == "" {
		s.writeDeviceResp(w, codeBadParam, "device_id is required", nil)
		return
	}

	mac := strings.ToLower(strings.TrimSpace(req.MAC))
	if mac != "" && !macPattern.MatchString(mac) {
		s.writeDeviceResp(w, codeBadParam, "mac format invalid (expected 12 lowercase hex)", nil)
		return
	}

	status := strings.TrimSpace(req.Status)
	if status == "" {
		status = "offline"
	}
	switch status {
	case "online", "offline", "pending":
	default:
		s.writeDeviceResp(w, codeBadParam, "invalid status (online|offline|pending)", nil)
		return
	}

	// 可选：每设备 frpc 开关校验并规范化（auto 统一存为空串）
	if req.FrpcMode != nil {
		v := strings.ToLower(strings.TrimSpace(*req.FrpcMode))
		switch v {
		case "on", "off":
			*req.FrpcMode = v
		case "", "auto":
			*req.FrpcMode = ""
		default:
			s.writeDeviceResp(w, codeBadParam, "invalid frpc_mode (on|off|auto)", nil)
			return
		}
	}

	device, err := s.getDeviceByDeviceID(deviceID)
	if err != nil {
		logger.Errorf("[FRPC DEVICE] create/approve DB error: device_id=%s err=%v", deviceID, err)
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}

	// 多租户开启时，跨租户创建/批准按「设备不存在」处理。
	if s.tenantMismatch(device, req.TenantOrgID) {
		s.writeDeviceResp(w, codeBadParam, "device not found", nil)
		return
	}

	umac := util.StrMac2Uint64(mac)

	if device == nil {
		now := time.Now()
		newDev := &models.Device{
			TenantOrgID:      s.requestTenant(req.TenantOrgID),
			DeviceID:         deviceID,
			DeviceName:       req.DeviceName,
			Model:            req.Model,
			Vendor:           "frpc",
			MACAddress:       mac,
			UMac:             umac,
			UserName:         req.Username,
			Password:         req.Password,
			Class:            2,
			Status:           status,
			AssignmentStatus: "assigned",
			LastHeartbeat:    &now,
			Group:            strings.TrimSpace(req.Group),
			Tags:             strings.TrimSpace(req.Tags),
		}
		if req.FrpcMode != nil {
			newDev.FrpcMode = *req.FrpcMode
		}
		if err := s.db.Create(newDev).Error; err != nil {
			if isDuplicateKeyError(err) {
				s.updateDeviceFields(deviceID, req, status, umac, mac)
			} else {
				logger.Errorf("[FRPC DEVICE] create device failed: device_id=%s err=%v", deviceID, err)
				s.writeDeviceResp(w, codeInternal, "internal error", nil)
				return
			}
		} else {
			logger.Infof("[FRPC DEVICE] manual registered device: device_id=%s mac=%s status=%s tenant=%s", deviceID, mac, status, newDev.TenantOrgID)
		}
	} else {
		s.updateDeviceFields(deviceID, req, status, umac, mac)
		logger.Infof("[FRPC DEVICE] approved device: device_id=%s mac=%s status=%s", deviceID, mac, status)
	}

	dev, _ := s.getDeviceByDeviceID(deviceID)
	s.writeDeviceResp(w, codeOK, "ok", dev)
}

// updateDeviceFields 按 device_id 更新设备字段
func (s *Server) updateDeviceFields(deviceID string, req createDeviceRequest, status string, umac uint64, mac string) {
	updates := map[string]interface{}{
		"status":            status,
		"status_reason":     "",
		"assignment_status": "assigned",
		"last_heartbeat":    time.Now(),
	}
	if req.DeviceName != "" {
		updates["device_name"] = req.DeviceName
	}
	if req.Model != "" {
		updates["model"] = req.Model
	}
	if mac != "" {
		updates["mac_address"] = mac
	}
	if umac != 0 {
		updates["umac"] = umac
	}
	if req.Username != "" {
		updates["user_name"] = req.Username
	}
	if req.Password != "" {
		updates["password"] = req.Password
	}
	if req.FrpcMode != nil {
		updates["frpc_mode"] = *req.FrpcMode
	}
	if req.Group != "" {
		updates["group_name"] = req.Group
	}
	if req.Tags != "" {
		updates["tags"] = req.Tags
	}
	if err := s.db.Model(&models.Device{}).
		Where("device_id = ? AND deleted_at IS NULL", deviceID).
		Updates(updates).Error; err != nil {
		logger.Errorf("[FRPC DEVICE] update device failed: device_id=%s err=%v", deviceID, err)
	}
}

// handleAutoRegisterConfig GET 查看 / PUT 修改自动注册开关（运行时生效）
func (s *Server) handleAutoRegisterConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.writeDeviceResp(w, codeOK, "ok", map[string]interface{}{
			"auto_register": s.autoRegisterEnabled(),
		})
	case http.MethodPut, http.MethodPost:
		var req struct {
			AutoRegister *bool `json:"auto_register"`
		}
		if err := decodeJSON(r, &req); err != nil {
			s.writeDeviceResp(w, codeBadParam, "invalid JSON: "+err.Error(), nil)
			return
		}
		if req.AutoRegister == nil {
			s.writeDeviceResp(w, codeBadParam, "auto_register is required", nil)
			return
		}
		s.setAutoRegister(*req.AutoRegister)
		logger.Infof("[FRPC DEVICE] auto_register set to %v (runtime)", *req.AutoRegister)
		s.writeDeviceResp(w, codeOK, "ok", map[string]interface{}{
			"auto_register": *req.AutoRegister,
		})
	default:
		s.writeDeviceResp(w, codeBadParam, "method not allowed", nil)
	}
}

// recordPendingJoin 记录"请求加入但未授权"的设备（auto_register=false 时被拒绝的 join）
func (s *Server) recordPendingJoin(req joinRequest, deviceID, ip string) {
	mac := strings.ToLower(strings.TrimSpace(req.MAC))
	umac := util.StrMac2Uint64(mac)
	now := time.Now()

	device, err := s.getDeviceByDeviceID(deviceID)
	if err != nil {
		logger.Errorf("[FRPC DEVICE] recordPendingJoin DB error: device_id=%s err=%v", deviceID, err)
		return
	}

	if device == nil {
		newDev := &models.Device{
			TenantOrgID:      "default",
			DeviceID:         deviceID,
			DeviceName:       req.Hostname,
			Model:            req.Model,
			Vendor:           "frpc",
			MACAddress:       mac,
			UMac:             umac,
			PubKey:           req.PubKey,
			Class:            2,
			Status:           "pending",
			AssignmentStatus: "unassigned",
			LastHeartbeat:    &now,
		}
		if err := s.db.Create(newDev).Error; err != nil {
			if !isDuplicateKeyError(err) {
				logger.Errorf("[FRPC DEVICE] recordPendingJoin create failed: device_id=%s err=%v", deviceID, err)
			}
		} else {
			logger.Infof("[FRPC DEVICE] recorded pending join (not approved): device_id=%s mac=%s ip=%s", deviceID, mac, ip)
		}
		return
	}

	// 已存在 → 标记 pending，便于管理员查看
	if err := s.db.Model(&models.Device{}).
		Where("device_id = ? AND deleted_at IS NULL", deviceID).
		Updates(map[string]interface{}{
			"status":         "pending",
			"mac_address":    mac,
			"device_name":    req.Hostname,
			"model":          req.Model,
			"last_heartbeat": now,
		}).Error; err != nil {
		logger.Errorf("[FRPC DEVICE] recordPendingJoin update failed: device_id=%s err=%v", deviceID, err)
	}
}

// 每设备 RADIUS 参数字段长度上限（北向接口校验用）
const (
	maxRadServerLen = 64
	maxRadSecretLen = 64
)

// deviceRadiusUpdateRequest 北向更新每设备 RADIUS 参数请求。
// 指针字段区分"未传"（nil，不动原值）与"显式赋值"（含空串清空，
// 清空后下次 join 自动重新填充；port 传 0 清空）。
type deviceRadiusUpdateRequest struct {
	RadAuthServer *string `json:"rad_auth_server"`
	RadAcctServer *string `json:"rad_acct_server"`
	RadNasIP      *string `json:"rad_nas_ip"`
	RadAuthSecret *string `json:"rad_auth_secret"`
	RadAcctSecret *string `json:"rad_acct_secret"`
	RadAuthPort   *int    `json:"rad_auth_port"`
	RadAcctPort   *int    `json:"rad_acct_port"`
}

// handleDeviceRadius 北向每设备 RADIUS 参数接口：
// GET  /api/v1/devices/radius/{device_id}  查看密钥与对接参数
// PUT  /api/v1/devices/radius/{device_id}  编辑参数（可重新生成密钥）
func (s *Server) handleDeviceRadius(w http.ResponseWriter, r *http.Request) {
	deviceID := strings.TrimPrefix(r.URL.Path, "/api/v1/devices/radius/")
	deviceID = strings.Trim(strings.TrimSpace(deviceID), "/")
	if deviceID == "" {
		s.writeDeviceResp(w, codeBadParam, "device_id is required", nil)
		return
	}

	switch r.Method {
	case http.MethodGet:
		s.handleGetDeviceRadius(w, deviceID)
	case http.MethodPut, http.MethodPost:
		s.handleUpdateDeviceRadius(w, r, deviceID)
	default:
		s.writeDeviceResp(w, codeBadParam, "method not allowed", nil)
	}
}

// radDeviceResp 组装响应体（secrets 透出，供运维与设备端排障）
func radDeviceResp(d *models.Device) map[string]interface{} {
	return map[string]interface{}{
		"device_id":       d.DeviceID,
		"rad_auth_server": d.RadAuthServer,
		"rad_auth_port":   d.RadAuthPort,
		"rad_auth_secret": d.RadAuthSecret,
		"rad_acct_server": d.RadAcctServer,
		"rad_acct_port":   d.RadAcctPort,
		"rad_acct_secret": d.RadAcctSecret,
		"rad_nas_ip":      d.RadNasIP,
	}
}

func (s *Server) handleGetDeviceRadius(w http.ResponseWriter, deviceID string) {
	dev, err := s.getDeviceByDeviceID(deviceID)
	if err != nil {
		logger.Errorf("[FRPC RADIUS] query DB error: device_id=%s err=%v", deviceID, err)
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}
	if dev == nil {
		s.writeDeviceResp(w, codeBadParam, "device not found", nil)
		return
	}
	logger.Infof("[FRPC RADIUS] queried device radius: device_id=%s", deviceID)
	s.writeDeviceResp(w, codeOK, "ok", radDeviceResp(dev))
}

func (s *Server) handleUpdateDeviceRadius(w http.ResponseWriter, r *http.Request, deviceID string) {
	var req deviceRadiusUpdateRequest
	if err := decodeJSON(r, &req); err != nil {
		s.writeDeviceResp(w, codeBadParam, "invalid JSON: "+err.Error(), nil)
		return
	}

	dev, err := s.getDeviceByDeviceID(deviceID)
	if err != nil {
		logger.Errorf("[FRPC RADIUS] query DB error: device_id=%s err=%v", deviceID, err)
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}
	if dev == nil {
		s.writeDeviceResp(w, codeBadParam, "device not found", nil)
		return
	}

	updates := map[string]interface{}{}

	checkLen := func(field string, label string) bool {
		if len(field) > maxRadServerLen {
			s.writeDeviceResp(w, codeBadParam, label+" too long (max 64)", nil)
			return false
		}
		return true
	}
	if req.RadAuthServer != nil && !checkLen(*req.RadAuthServer, "rad_auth_server") {
		return
	}
	if req.RadAcctServer != nil && !checkLen(*req.RadAcctServer, "rad_acct_server") {
		return
	}
	if req.RadNasIP != nil && !checkLen(*req.RadNasIP, "rad_nas_ip") {
		return
	}
	if req.RadAuthSecret != nil && len(*req.RadAuthSecret) > maxRadSecretLen {
		s.writeDeviceResp(w, codeBadParam, "rad_auth_secret too long (max 64)", nil)
		return
	}
	if req.RadAcctSecret != nil && len(*req.RadAcctSecret) > maxRadSecretLen {
		s.writeDeviceResp(w, codeBadParam, "rad_acct_secret too long (max 64)", nil)
		return
	}
	if req.RadAuthPort != nil && (*req.RadAuthPort < 0 || *req.RadAuthPort > 65535) {
		s.writeDeviceResp(w, codeBadParam, "invalid rad_auth_port", nil)
		return
	}
	if req.RadAcctPort != nil && (*req.RadAcctPort < 0 || *req.RadAcctPort > 65535) {
		s.writeDeviceResp(w, codeBadParam, "invalid rad_acct_port", nil)
		return
	}

	if req.RadAuthServer != nil {
		updates["rad_auth_server"] = *req.RadAuthServer
	}
	if req.RadAcctServer != nil {
		updates["rad_acct_server"] = *req.RadAcctServer
	}
	if req.RadNasIP != nil {
		updates["rad_nas_ip"] = *req.RadNasIP
	}
	if req.RadAuthSecret != nil {
		updates["rad_auth_secret"] = *req.RadAuthSecret
	}
	if req.RadAcctSecret != nil {
		updates["rad_acct_secret"] = *req.RadAcctSecret
	}
	if req.RadAuthPort != nil {
		updates["rad_auth_port"] = *req.RadAuthPort
	}
	if req.RadAcctPort != nil {
		updates["rad_acct_port"] = *req.RadAcctPort
	}

	if len(updates) > 0 {
		if err := s.db.Model(&models.Device{}).
			Where("device_id = ? AND deleted_at IS NULL", deviceID).
			Updates(updates).Error; err != nil {
			logger.Errorf("[FRPC RADIUS] update failed: device_id=%s err=%v", deviceID, err)
			s.writeDeviceResp(w, codeInternal, "internal error", nil)
			return
		}
	}

	logger.Infof("[FRPC RADIUS] updated device radius: device_id=%s fields=%v", deviceID, updates)

	dev, _ = s.getDeviceByDeviceID(deviceID)
	s.writeDeviceResp(w, codeOK, "ok", radDeviceResp(dev))
}
