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
	if err := db.Order("id DESC").Offset(offset).Limit(size).Find(&list).Error; err != nil {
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
		Username:          req.Username,
		Password:          encrypted,
		DisplayName:       req.DisplayName,
		Status:            req.Status,
		Remark:            req.Remark,
		DownRateMbps:      req.DownRateMbps,
		UpRateMbps:        req.UpRateMbps,
		DataQuotaMB:       req.DataQuotaMB,
		SessionTimeoutSec: req.SessionTimeoutSec,
		IdleTimeoutSec:    req.IdleTimeoutSec,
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
