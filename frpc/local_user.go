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
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"gorm.io/gorm"

	"frps_helper/api"
	"frps_helper/models"
	"frps_helper/pkg/ca"
	"frps_helper/pkg/logger"
)

// ---------- 本地用户 API ----------

func (s *Server) handleLocalUsers(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.listLocalUsers(w, r)
	case http.MethodPost:
		s.createLocalUser(w, r)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, errResp("method_not_allowed"))
	}
}

func (s *Server) handleLocalUserByID(w http.ResponseWriter, r *http.Request) {
	// path=/api/v1/local-users/{id} 或 /api/v1/local-users/{id}/login-logs
	remain := strings.TrimPrefix(r.URL.Path, "/api/v1/local-users/")
	parts := strings.Split(remain, "/")
	id, err := strconv.ParseUint(parts[0], 10, 32)
	if err != nil || id == 0 {
		writeJSON(w, http.StatusBadRequest, errResp("invalid_user_id"))
		return
	}

	if len(parts) >= 2 && parts[1] == "login-logs" {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, errResp("method_not_allowed"))
			return
		}
		s.listLocalUserLogs(w, r, uint(id))
		return
	}

	switch r.Method {
	case http.MethodGet:
		s.getLocalUser(w, uint(id))
	case http.MethodPut:
		s.updateLocalUser(w, r, uint(id))
	case http.MethodDelete:
		s.deleteLocalUser(w, uint(id))
	default:
		writeJSON(w, http.StatusMethodNotAllowed, errResp("method_not_allowed"))
	}
}

func (s *Server) listLocalUsers(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page <= 0 {
		page = 1
	}
	size, _ := strconv.Atoi(r.URL.Query().Get("size"))
	if size <= 0 {
		size = defaultPageSize
	}
	if size > maxPageSize {
		size = maxPageSize
	}

	db := s.db.Model(&models.LocalUser{})
	if q != "" {
		db = db.Where("username LIKE ? OR display_name LIKE ? OR remark LIKE ?",
			"%"+q+"%", "%"+q+"%", "%"+q+"%")
	}
	if status != "" {
		db = db.Where("status = ?", status)
	}

	var total int64
	if err := db.Count(&total).Error; err != nil {
		logger.Errorf("[FRPC] count local users: %v", err)
		writeJSON(w, http.StatusInternalServerError, errResp("db_error"))
		return
	}

	var list []models.LocalUser
	offset := (page - 1) * size
	// 默认按最后登录时间倒序：活跃用户排在前，从未登录的排最后，
	// 便于在页面第一屏看到「最后登录」随登录实时变化。
	if err := db.Order("(last_login_at IS NULL) ASC, last_login_at DESC, id DESC").
		Offset(offset).Limit(size).Find(&list).Error; err != nil {
		logger.Errorf("[FRPC] list local users: %v", err)
		writeJSON(w, http.StatusInternalServerError, errResp("db_error"))
		return
	}

	writeJSON(w, http.StatusOK, okResp(map[string]any{
		"list":  list,
		"total": total,
		"page":  page,
		"size":  size,
	}))
}

// 网络策略字段上限（0 = 不限；与设计文档 §3.1 一致）
const (
	maxNetworkRateMbps   = 34359    // 2^32 / 125000，超出 uint32 无法用 VSA 子属性 10/11 表达
	maxDataQuotaMB       = 5000000  // 约 4.77 TiB
	maxSessionTimeoutSec = 31536000 // 365 天，webauthd 超过该值会钳制
	maxIdleTimeoutSec    = 86400    // 1 天
	maxOnlineLimit       = 9999     // 单用户最大并发会话数上限
)

// localUserCreateReq 创建/更新请求（password 明文，服务端 CA 加密）
type localUserCreateReq struct {
	Username    string `json:"username"`
	Password    string `json:"password"`
	DisplayName string `json:"display_name"`
	Status      string `json:"status"`
	Remark      string `json:"remark"`

	// 网络策略（认证成功时随 Access-Accept 下发；0 = 不限）
	DownRateMbps      uint32 `json:"down_rate_mbps"`
	UpRateMbps        uint32 `json:"up_rate_mbps"`
	DataQuotaMB       uint32 `json:"data_quota_mb"`
	SessionTimeoutSec uint32 `json:"session_timeout_sec"`
	IdleTimeoutSec    uint32 `json:"idle_timeout_sec"`

	// 并发会话策略（0 = 不限；policy: 0=拒绝新登录，1=下线最早会话）
	MaxOnline            uint32 `json:"max_online"`
	OnlineConflictPolicy uint32 `json:"online_conflict_policy"`

	// 引用的用户模板 ID（0 = 手动设置；>0 时策略字段以模板为准）
	TemplateID uint `json:"template_id"`
}

// validateLocalUserPolicy 校验网络策略字段范围，返回错误码（空串表示通过）。
func validateLocalUserPolicy(req *localUserCreateReq) string {
	if req.DownRateMbps > maxNetworkRateMbps {
		return "invalid_down_rate"
	}
	if req.UpRateMbps > maxNetworkRateMbps {
		return "invalid_up_rate"
	}
	if req.DataQuotaMB > maxDataQuotaMB {
		return "invalid_data_quota"
	}
	if req.SessionTimeoutSec > maxSessionTimeoutSec {
		return "invalid_session_timeout"
	}
	if req.IdleTimeoutSec > maxIdleTimeoutSec {
		return "invalid_idle_timeout"
	}
	if req.MaxOnline > maxOnlineLimit {
		return "invalid_max_online"
	}
	if req.OnlineConflictPolicy > 1 {
		return "invalid_online_conflict_policy"
	}
	return ""
}

func (s *Server) createLocalUser(w http.ResponseWriter, r *http.Request) {
	var req localUserCreateReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, errResp("bad_json"))
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	req.DisplayName = strings.TrimSpace(req.DisplayName)
	req.Remark = strings.TrimSpace(req.Remark)

	if req.Username == "" {
		writeJSON(w, http.StatusBadRequest, errResp("username_required"))
		return
	}
	if len(req.Username) > 128 {
		writeJSON(w, http.StatusBadRequest, errResp("username_too_long"))
		return
	}
	if req.Password == "" {
		writeJSON(w, http.StatusBadRequest, errResp("password_required"))
		return
	}
	if req.Status == "" {
		req.Status = "active"
	}
	if req.Status != "active" && req.Status != "disabled" {
		writeJSON(w, http.StatusBadRequest, errResp("invalid_status"))
		return
	}
	if code := validateLocalUserPolicy(&req); code != "" {
		writeJSON(w, http.StatusBadRequest, errResp(code))
		return
	}

	// 引用模板：策略字段整组以模板为准（模板须启用）
	var tpl *models.LocalUserTemplate
	if req.TemplateID > 0 {
		var code string
		tpl, code = s.loadActiveTemplate(req.TemplateID)
		if code != "" {
			writeJSON(w, http.StatusBadRequest, errResp(code))
			return
		}
		req.DownRateMbps = tpl.DownRateMbps
		req.UpRateMbps = tpl.UpRateMbps
		req.DataQuotaMB = tpl.DataQuotaMB
		req.SessionTimeoutSec = tpl.SessionTimeoutSec
		req.IdleTimeoutSec = tpl.IdleTimeoutSec
		req.MaxOnline = tpl.MaxOnline
		req.OnlineConflictPolicy = tpl.OnlineConflictPolicy
	}

	caSvc := ca.Get()
	if caSvc == nil {
		writeJSON(w, http.StatusServiceUnavailable, errResp("ca_unavailable"))
		return
	}
	encrypted, err := caSvc.Encrypt([]byte(req.Password))
	if err != nil {
		logger.Errorf("[FRPC] encrypt local user password: %v", err)
		writeJSON(w, http.StatusInternalServerError, errResp("encrypt_failed"))
		return
	}

	u := &models.LocalUser{
		Username:             req.Username,
		Password:             encrypted,
		DisplayName:          req.DisplayName,
		Status:               req.Status,
		Remark:               req.Remark,
		DownRateMbps:         req.DownRateMbps,
		UpRateMbps:           req.UpRateMbps,
		DataQuotaMB:          req.DataQuotaMB,
		SessionTimeoutSec:    req.SessionTimeoutSec,
		IdleTimeoutSec:       req.IdleTimeoutSec,
		MaxOnline:            req.MaxOnline,
		OnlineConflictPolicy: req.OnlineConflictPolicy,
		TemplateID:           req.TemplateID,
	}
	if err := s.db.Create(u).Error; err != nil {
		if isUniqueViolation(err) {
			writeJSON(w, http.StatusConflict, errResp("username_exists"))
			return
		}
		logger.Errorf("[FRPC] create local user: %v", err)
		writeJSON(w, http.StatusInternalServerError, errResp("db_error"))
		return
	}
	writeJSON(w, http.StatusOK, okResp(u))
}

func (s *Server) getLocalUser(w http.ResponseWriter, id uint) {
	var u models.LocalUser
	if err := s.db.First(&u, id).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			writeJSON(w, http.StatusNotFound, errResp("not_found"))
			return
		}
		writeJSON(w, http.StatusInternalServerError, errResp("db_error"))
		return
	}
	writeJSON(w, http.StatusOK, okResp(&u))
}

func (s *Server) updateLocalUser(w http.ResponseWriter, r *http.Request, id uint) {
	var existing models.LocalUser
	if err := s.db.First(&existing, id).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			writeJSON(w, http.StatusNotFound, errResp("not_found"))
			return
		}
		writeJSON(w, http.StatusInternalServerError, errResp("db_error"))
		return
	}

	var req localUserCreateReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, errResp("bad_json"))
		return
	}
	req.DisplayName = strings.TrimSpace(req.DisplayName)
	req.Remark = strings.TrimSpace(req.Remark)
	if code := validateLocalUserPolicy(&req); code != "" {
		writeJSON(w, http.StatusBadRequest, errResp(code))
		return
	}

	// 模板引用：切换到新模板时整组重新初始化；保持原模板（即使已禁用）时保留手填值。
	if req.TemplateID > 0 {
		var tpl models.LocalUserTemplate
		if err := s.db.First(&tpl, req.TemplateID).Error; err != nil {
			if err == gorm.ErrRecordNotFound {
				writeJSON(w, http.StatusBadRequest, errResp("template_not_found"))
				return
			}
			writeJSON(w, http.StatusInternalServerError, errResp("db_error"))
			return
		}
		if tpl.Status != "active" && tpl.ID != existing.TemplateID {
			writeJSON(w, http.StatusBadRequest, errResp("template_disabled"))
			return
		}
		if tpl.ID != existing.TemplateID {
			req.DownRateMbps = tpl.DownRateMbps
			req.UpRateMbps = tpl.UpRateMbps
			req.DataQuotaMB = tpl.DataQuotaMB
			req.SessionTimeoutSec = tpl.SessionTimeoutSec
			req.IdleTimeoutSec = tpl.IdleTimeoutSec
			req.MaxOnline = tpl.MaxOnline
			req.OnlineConflictPolicy = tpl.OnlineConflictPolicy
		}
	}

	updates := map[string]interface{}{}
	if req.Status != "" {
		if req.Status != "active" && req.Status != "disabled" {
			writeJSON(w, http.StatusBadRequest, errResp("invalid_status"))
			return
		}
		updates["status"] = req.Status
	}
	if req.DisplayName != "" || req.DisplayName == "" {
		updates["display_name"] = req.DisplayName
	}
	if req.Remark != "" || req.Remark == "" {
		updates["remark"] = req.Remark
	}
	if req.Password != "" {
		if len(req.Password) > 128 {
			writeJSON(w, http.StatusBadRequest, errResp("password_too_long"))
			return
		}
		caSvc := ca.Get()
		if caSvc == nil {
			writeJSON(w, http.StatusServiceUnavailable, errResp("ca_unavailable"))
			return
		}
		enc, err := caSvc.Encrypt([]byte(req.Password))
		if err != nil {
			logger.Errorf("[FRPC] encrypt local user password: %v", err)
			writeJSON(w, http.StatusInternalServerError, errResp("encrypt_failed"))
			return
		}
		updates["password"] = enc
	}

	// 网络策略整组覆盖：0 是合法值（重置为不限），因此不跳过零值；
	// 表单每次提交全部策略字段，旧客户端不传时按 0 处理。
	updates["down_rate_mbps"] = req.DownRateMbps
	updates["up_rate_mbps"] = req.UpRateMbps
	updates["data_quota_mb"] = req.DataQuotaMB
	updates["session_timeout_sec"] = req.SessionTimeoutSec
	updates["idle_timeout_sec"] = req.IdleTimeoutSec
	updates["max_online"] = req.MaxOnline
	updates["online_conflict_policy"] = req.OnlineConflictPolicy
	updates["template_id"] = req.TemplateID

	if len(updates) == 0 {
		writeJSON(w, http.StatusBadRequest, errResp("nothing_to_update"))
		return
	}

	if err := s.db.Model(&existing).Updates(updates).Error; err != nil {
		logger.Errorf("[FRPC] update local user id=%d: %v", id, err)
		writeJSON(w, http.StatusInternalServerError, errResp("db_error"))
		return
	}
	writeJSON(w, http.StatusOK, okResp(nil))
}

func (s *Server) deleteLocalUser(w http.ResponseWriter, id uint) {
	if err := s.db.Delete(&models.LocalUser{}, id).Error; err != nil {
		logger.Errorf("[FRPC] delete local user id=%d: %v", id, err)
		writeJSON(w, http.StatusInternalServerError, errResp("db_error"))
		return
	}
	writeJSON(w, http.StatusOK, okResp(nil))
}

func (s *Server) listLocalUserLogs(w http.ResponseWriter, r *http.Request, id uint) {
	var u models.LocalUser
	if err := s.db.First(&u, id).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			writeJSON(w, http.StatusNotFound, errResp("not_found"))
			return
		}
		writeJSON(w, http.StatusInternalServerError, errResp("db_error"))
		return
	}

	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}

	var logs []models.LocalUserLoginLog
	if err := s.db.Where("username = ?", u.Username).
		Order("created_at DESC").Limit(limit).Find(&logs).Error; err != nil {
		logger.Errorf("[FRPC] list local user logs: %v", err)
		writeJSON(w, http.StatusInternalServerError, errResp("db_error"))
		return
	}
	writeJSON(w, http.StatusOK, okResp(map[string]any{
		"username": u.Username,
		"logs":     logs,
	}))
}

// ==================== 用户模板 ====================

// userTemplateReq 用户模板新建/更新请求。
type userTemplateReq struct {
	Name                 string `json:"name"`
	Status               string `json:"status"`
	Remark               string `json:"remark"`
	DownRateMbps         uint32 `json:"down_rate_mbps"`
	UpRateMbps           uint32 `json:"up_rate_mbps"`
	DataQuotaMB          uint32 `json:"data_quota_mb"`
	SessionTimeoutSec    uint32 `json:"session_timeout_sec"`
	IdleTimeoutSec       uint32 `json:"idle_timeout_sec"`
	MaxOnline            uint32 `json:"max_online"`
	OnlineConflictPolicy uint32 `json:"online_conflict_policy"`
}

// policyMap 返回模板策略字段的整组更新 map（0 是合法值，不能跳过零值）。
func (req *userTemplateReq) policyMap() map[string]interface{} {
	return map[string]interface{}{
		"down_rate_mbps":         req.DownRateMbps,
		"up_rate_mbps":           req.UpRateMbps,
		"data_quota_mb":          req.DataQuotaMB,
		"session_timeout_sec":    req.SessionTimeoutSec,
		"idle_timeout_sec":       req.IdleTimeoutSec,
		"max_online":             req.MaxOnline,
		"online_conflict_policy": req.OnlineConflictPolicy,
	}
}

// normalizeTemplateReq 归一化并校验模板字段，返回错误码（空串表示通过）。
func normalizeTemplateReq(req *userTemplateReq) string {
	req.Name = strings.TrimSpace(req.Name)
	req.Remark = strings.TrimSpace(req.Remark)
	if req.Name == "" {
		return "template_name_required"
	}
	if len([]rune(req.Name)) > 64 {
		return "template_name_too_long"
	}
	if req.Status == "" {
		req.Status = "active"
	}
	if req.Status != "active" && req.Status != "disabled" {
		return "invalid_status"
	}
	return validateLocalUserPolicy(&localUserCreateReq{
		DownRateMbps:         req.DownRateMbps,
		UpRateMbps:           req.UpRateMbps,
		DataQuotaMB:          req.DataQuotaMB,
		SessionTimeoutSec:    req.SessionTimeoutSec,
		IdleTimeoutSec:       req.IdleTimeoutSec,
		MaxOnline:            req.MaxOnline,
		OnlineConflictPolicy: req.OnlineConflictPolicy,
	})
}

// loadActiveTemplate 读取启用状态的模板（新建用户或切换模板时使用）。
func (s *Server) loadActiveTemplate(id uint) (*models.LocalUserTemplate, string) {
	var tpl models.LocalUserTemplate
	if err := s.db.First(&tpl, id).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			return nil, "template_not_found"
		}
		logger.Errorf("[FRPC] load user template id=%d: %v", id, err)
		return nil, "db_error"
	}
	if tpl.Status != "active" {
		return nil, "template_disabled"
	}
	return &tpl, ""
}

// templateWithCount 列表/详情返回：模板字段 + 引用用户数。
type templateWithCount struct {
	models.LocalUserTemplate
	UserCount int64 `json:"user_count"`
}

func (s *Server) handleUserTemplates(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.listUserTemplates(w)
	case http.MethodPost:
		s.createUserTemplate(w, r)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, errResp("method_not_allowed"))
	}
}

func (s *Server) listUserTemplates(w http.ResponseWriter) {
	var list []models.LocalUserTemplate
	if err := s.db.Order("id DESC").Find(&list).Error; err != nil {
		logger.Errorf("[FRPC] list user templates: %v", err)
		writeJSON(w, http.StatusInternalServerError, errResp("db_error"))
		return
	}
	type countRow struct {
		TemplateID uint  `gorm:"column:template_id"`
		Cnt        int64 `gorm:"column:cnt"`
	}
	var rows []countRow
	if err := s.db.Model(&models.LocalUser{}).
		Select("template_id, count(*) AS cnt").
		Where("template_id > 0").Group("template_id").Scan(&rows).Error; err != nil {
		logger.Errorf("[FRPC] count template users: %v", err)
	}
	counts := make(map[uint]int64, len(rows))
	for _, it := range rows {
		counts[it.TemplateID] = it.Cnt
	}
	out := make([]templateWithCount, 0, len(list))
	for _, t := range list {
		out = append(out, templateWithCount{LocalUserTemplate: t, UserCount: counts[t.ID]})
	}
	writeJSON(w, http.StatusOK, okResp(map[string]any{"list": out}))
}

func (s *Server) createUserTemplate(w http.ResponseWriter, r *http.Request) {
	var req userTemplateReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, errResp("bad_json"))
		return
	}
	if code := normalizeTemplateReq(&req); code != "" {
		writeJSON(w, http.StatusBadRequest, errResp(code))
		return
	}
	tpl := &models.LocalUserTemplate{
		Name:                 req.Name,
		Status:               req.Status,
		Remark:               req.Remark,
		DownRateMbps:         req.DownRateMbps,
		UpRateMbps:           req.UpRateMbps,
		DataQuotaMB:          req.DataQuotaMB,
		SessionTimeoutSec:    req.SessionTimeoutSec,
		IdleTimeoutSec:       req.IdleTimeoutSec,
		MaxOnline:            req.MaxOnline,
		OnlineConflictPolicy: req.OnlineConflictPolicy,
	}
	if err := s.db.Create(tpl).Error; err != nil {
		if isUniqueViolation(err) {
			writeJSON(w, http.StatusConflict, errResp("template_name_exists"))
			return
		}
		logger.Errorf("[FRPC] create user template: %v", err)
		writeJSON(w, http.StatusInternalServerError, errResp("db_error"))
		return
	}
	writeJSON(w, http.StatusOK, okResp(tpl))
}

func (s *Server) handleUserTemplateByID(w http.ResponseWriter, r *http.Request) {
	remain := strings.TrimPrefix(r.URL.Path, "/api/v1/user-templates/")
	parts := strings.Split(remain, "/")
	id, err := strconv.ParseUint(parts[0], 10, 32)
	if err != nil || id == 0 {
		writeJSON(w, http.StatusBadRequest, errResp("invalid_template_id"))
		return
	}
	if len(parts) >= 2 && parts[1] == "status" {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, errResp("method_not_allowed"))
			return
		}
		s.setUserTemplateStatus(w, r, uint(id))
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.getUserTemplate(w, uint(id))
	case http.MethodPut:
		s.updateUserTemplate(w, r, uint(id))
	case http.MethodDelete:
		s.deleteUserTemplate(w, uint(id))
	default:
		writeJSON(w, http.StatusMethodNotAllowed, errResp("method_not_allowed"))
	}
}

func (s *Server) getUserTemplate(w http.ResponseWriter, id uint) {
	var tpl models.LocalUserTemplate
	if err := s.db.First(&tpl, id).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			writeJSON(w, http.StatusNotFound, errResp("not_found"))
			return
		}
		writeJSON(w, http.StatusInternalServerError, errResp("db_error"))
		return
	}
	var cnt int64
	_ = s.db.Model(&models.LocalUser{}).Where("template_id = ?", id).Count(&cnt).Error
	writeJSON(w, http.StatusOK, okResp(templateWithCount{LocalUserTemplate: tpl, UserCount: cnt}))
}

func (s *Server) updateUserTemplate(w http.ResponseWriter, r *http.Request, id uint) {
	var existing models.LocalUserTemplate
	if err := s.db.First(&existing, id).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			writeJSON(w, http.StatusNotFound, errResp("not_found"))
			return
		}
		writeJSON(w, http.StatusInternalServerError, errResp("db_error"))
		return
	}
	var req userTemplateReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, errResp("bad_json"))
		return
	}
	if code := normalizeTemplateReq(&req); code != "" {
		writeJSON(w, http.StatusBadRequest, errResp(code))
		return
	}

	updates := map[string]interface{}{
		"name":   req.Name,
		"status": req.Status,
		"remark": req.Remark,
	}
	for k, v := range req.policyMap() {
		updates[k] = v
	}

	// 模板修改需同步批量覆盖所有引用用户的策略字段。
	var affected int64
	err := s.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&models.LocalUserTemplate{}).Where("id = ?", id).
			Updates(updates).Error; err != nil {
			return err
		}
		res := tx.Model(&models.LocalUser{}).Where("template_id = ?", id).
			Updates(req.policyMap())
		if res.Error != nil {
			return res.Error
		}
		affected = res.RowsAffected
		return nil
	})
	if err != nil {
		if isUniqueViolation(err) {
			writeJSON(w, http.StatusConflict, errResp("template_name_exists"))
			return
		}
		logger.Errorf("[FRPC] update user template id=%d: %v", id, err)
		writeJSON(w, http.StatusInternalServerError, errResp("db_error"))
		return
	}
	writeJSON(w, http.StatusOK, okResp(map[string]any{"affected": affected}))
}

func (s *Server) deleteUserTemplate(w http.ResponseWriter, id uint) {
	var cnt int64
	if err := s.db.Model(&models.LocalUser{}).Where("template_id = ?", id).
		Count(&cnt).Error; err != nil {
		writeJSON(w, http.StatusInternalServerError, errResp("db_error"))
		return
	}
	if cnt > 0 {
		// 被引用时不可删除，只能置为禁用
		writeJSON(w, http.StatusConflict, errResp("template_in_use"))
		return
	}
	var tpl models.LocalUserTemplate
	if err := s.db.First(&tpl, id).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			writeJSON(w, http.StatusNotFound, errResp("not_found"))
			return
		}
		writeJSON(w, http.StatusInternalServerError, errResp("db_error"))
		return
	}
	if err := s.db.Delete(&tpl).Error; err != nil {
		logger.Errorf("[FRPC] delete user template id=%d: %v", id, err)
		writeJSON(w, http.StatusInternalServerError, errResp("db_error"))
		return
	}
	writeJSON(w, http.StatusOK, okResp(nil))
}

func (s *Server) setUserTemplateStatus(w http.ResponseWriter, r *http.Request, id uint) {
	var req struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, errResp("bad_json"))
		return
	}
	if req.Status != "active" && req.Status != "disabled" {
		writeJSON(w, http.StatusBadRequest, errResp("invalid_status"))
		return
	}
	var tpl models.LocalUserTemplate
	if err := s.db.First(&tpl, id).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			writeJSON(w, http.StatusNotFound, errResp("not_found"))
			return
		}
		writeJSON(w, http.StatusInternalServerError, errResp("db_error"))
		return
	}
	if err := s.db.Model(&tpl).Update("status", req.Status).Error; err != nil {
		logger.Errorf("[FRPC] set user template status id=%d: %v", id, err)
		writeJSON(w, http.StatusInternalServerError, errResp("db_error"))
		return
	}
	writeJSON(w, http.StatusOK, okResp(nil))
}

// addLoginLogReq 追加一条登录日志的请求（供上层管理端记录强制下线等事件）。
type addLoginLogReq struct {
	Username      string `json:"username"`
	Success       bool   `json:"success"`
	Event         string `json:"event"`
	SourceIP      string `json:"source_ip"`
	UserIP        string `json:"user_ip"`
	MAC           string `json:"mac"`
	AcctSessionID string `json:"acct_session_id"`
	NASIP         string `json:"nas_ip"`
	NASID         string `json:"nas_id"`
	Msg           string `json:"msg"`
}

// handleAddLoginLog 追加登录日志（POST /api/v1/login-logs）。
// 与 RADIUS 认证路径写入同一张表，使登录日志能覆盖「被强制下线」等非认证事件。
func (s *Server) handleAddLoginLog(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, errResp("method_not_allowed"))
		return
	}
	var req addLoginLogReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, errResp("bad_json"))
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" {
		writeJSON(w, http.StatusBadRequest, errResp("username_required"))
		return
	}
	// 强制下线等事件通常只带 NAS-Identifier（device_id），按设备补全 NAS-IP，
	// 保持与 RADIUS 认证日志里的 nas_ip 口径一致（优先设备 RADIUS 配置的 NAS IP）。
	if req.NASIP == "" && req.NASID != "" {
		var dev models.Device
		if err := s.db.Select("rad_nas_ip", "ext_ip_address", "lan_ip").
			Where("device_id = ?", req.NASID).First(&dev).Error; err == nil {
			req.NASIP = firstNonEmptyString(dev.RadNasIP, dev.ExtIPAddress, dev.LanIP)
		}
	}
	if req.Event == "" {
		if strings.HasPrefix(req.Msg, "force_offline") {
			req.Event = "force_offline"
		} else {
			req.Event = "auth"
		}
	}
	// 按会话 ID 从在线会话表补全终端 IP / MAC / 上线时间，并计算在线时长，
	// 使强制下线记录不再缺失来源 IP 与在线时段。
	var onlineAt, offlineAt *time.Time
	var onlineSeconds int64
	if req.AcctSessionID != "" {
		var sess models.RadiusAcctSession
		if err := s.db.Where("acct_session_id = ?", req.AcctSessionID).First(&sess).Error; err == nil {
			if req.UserIP == "" {
				req.UserIP = sess.FramedIPAddress
			}
			if req.MAC == "" {
				req.MAC = sess.CallingStationID
			}
			start := sess.AcctStartTime
			onlineAt = &start
			now := time.Now()
			offlineAt = &now
			onlineSeconds = int64(now.Sub(start).Seconds())
			if onlineSeconds < 0 {
				onlineSeconds = 0
			}
		}
	}
	if req.Event == "force_offline" && offlineAt == nil {
		now := time.Now()
		offlineAt = &now
	}
	// 来源 IP 兜底：无请求来源时用终端 IP / NAS IP，避免出现空值。
	if req.SourceIP == "" {
		req.SourceIP = firstNonEmptyString(req.UserIP, req.NASIP)
	}
	log := &models.LocalUserLoginLog{
		Username:      req.Username,
		Success:       req.Success,
		Event:         req.Event,
		SourceIP:      req.SourceIP,
		UserIP:        req.UserIP,
		MAC:           req.MAC,
		AcctSessionID: req.AcctSessionID,
		OnlineAt:      onlineAt,
		OfflineAt:     offlineAt,
		OnlineSeconds: onlineSeconds,
		NASIP:         req.NASIP,
		NASID:         req.NASID,
		Msg:           req.Msg,
		CreatedAt:     time.Now(),
	}
	if err := s.db.Create(log).Error; err != nil {
		logger.Errorf("[FRPC] add login log user=%s: %v", req.Username, err)
		writeJSON(w, http.StatusInternalServerError, errResp("db_error"))
		return
	}
	writeJSON(w, http.StatusOK, okResp(nil))
}

// ---------- 通用响应（与 frps_helper 其余接口保持同一信封：error_code/msg/body） ----------

func okResp(data interface{}) *api.Response {
	return api.NewResponse(0, "", data)
}
func errResp(msg string) *api.Response {
	return api.NewResponse(1, msg, nil)
}

// writeJSON 统一按 HTTP 200 输出信封，业务错误通过 error_code 表达，
// 与 server.go 的 writeDeviceResp 保持一致，便于北向客户端 unwrap。
func writeJSON(w http.ResponseWriter, _ int, body *api.Response) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(body)
}

// firstNonEmptyString 返回第一个非空字符串（用于 NAS-IP 多字段兜底）。
func firstNonEmptyString(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func isUniqueViolation(err error) bool {
	// 覆盖 SQLite / PostgreSQL / MySQL 常见唯一冲突错误
	if err == nil {
		return false
	}
	msg := err.Error()
	for _, kw := range []string{"UNIQUE constraint", "unique_violation", "Duplicate entry", "duplicate key"} {
		if strings.Contains(strings.ToLower(msg), strings.ToLower(kw)) {
			return true
		}
	}
	return false
}
