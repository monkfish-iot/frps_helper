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

package wifiagent

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"gorm.io/gorm"

	"frps_helper/api"
	"frps_helper/models"
)

const (
	managePageDefault = 20
	managePageMax     = 100
	codeManageOK      = 0
	codeManageBad     = -1002
)

type manageHandler struct {
	db *gorm.DB
}

// RegisterManage 在 7443 管理面注册 wifiagent 只读查询接口。
func RegisterManage(mux *http.ServeMux, db *gorm.DB) {
	if mux == nil || db == nil {
		return
	}
	m := &manageHandler{db: db}
	mux.HandleFunc("/api/v1/wifiagent/devices", m.handleDevices)
	mux.HandleFunc("/api/v1/wifiagent/batches", m.handleBatches)
	mux.HandleFunc("/api/v1/wifiagent/events", m.handleEvents)
	mux.HandleFunc("/api/v1/wifiagent/gaps", m.handleGaps)
	mux.HandleFunc("/api/v1/wifiagent/gaps/resolve", m.handleGapResolve)
	mux.HandleFunc("/api/v1/wifiagent/config", m.handleConfig)
	mux.HandleFunc("/api/v1/wifiagent/commands", m.handleCommands)
	registerAlertManage(mux, m)
}

type pageResult struct {
	Total    int64       `json:"total"`
	Page     int         `json:"page"`
	PageSize int         `json:"page_size"`
	Items    interface{} `json:"items"`
}

func (m *manageHandler) handleDevices(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeManage(w, codeManageBad, "method not allowed", nil)
		return
	}
	q := r.URL.Query()
	page, size := pageParams(q)
	dbq := m.db.Model(&models.WADeviceState{})
	if v := strings.TrimSpace(q.Get("device_id")); v != "" {
		if isTrue(q.Get("exact")) {
			dbq = dbq.Where("device_id = ?", v)
		} else {
			dbq = dbq.Where("device_id LIKE ?", "%"+v+"%")
		}
	}
	if v := strings.TrimSpace(q.Get("tenant_org_id")); v != "" {
		dbq = dbq.Where("tenant_org_id = ?", v)
	}
	if v := strings.TrimSpace(q.Get("boot_id")); v != "" {
		dbq = dbq.Where("boot_id = ?", v)
	}
	var total int64
	if err := dbq.Count(&total).Error; err != nil {
		writeManage(w, codeManageBad, "query failed", nil)
		return
	}
	var items []models.WADeviceState
	if err := dbq.Order("last_seen DESC").Limit(size).Offset((page - 1) * size).
		Find(&items).Error; err != nil {
		writeManage(w, codeManageBad, "query failed", nil)
		return
	}
	writeManage(w, codeManageOK, "ok", pageResult{Total: total, Page: page, PageSize: size, Items: items})
}

func (m *manageHandler) handleBatches(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeManage(w, codeManageBad, "method not allowed", nil)
		return
	}
	q := r.URL.Query()
	page, size := pageParams(q)
	dbq := m.db.Model(&models.WABatch{})
	dbq = batchFilters(dbq, q)
	var total int64
	if err := dbq.Count(&total).Error; err != nil {
		writeManage(w, codeManageBad, "query failed", nil)
		return
	}
	items := make([]models.WABatch, 0, size)
	sel := dbq.Order("id DESC").Limit(size).Offset((page - 1) * size)
	if !isTrue(q.Get("include_payload")) {
		sel = sel.Select("id, batch_id, device_id, tenant_org_id, boot_id, batch_type, " +
			"seq_from, seq_to, digest, size, ts_device, ts_quality, received_at")
	}
	if err := sel.Find(&items).Error; err != nil {
		writeManage(w, codeManageBad, "query failed", nil)
		return
	}
	writeManage(w, codeManageOK, "ok", pageResult{Total: total, Page: page, PageSize: size, Items: items})
}

func (m *manageHandler) handleEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeManage(w, codeManageBad, "method not allowed", nil)
		return
	}
	q := r.URL.Query()
	page, size := pageParams(q)
	dbq := m.db.Model(&models.WAEvent{})
	if v := strings.TrimSpace(q.Get("device_id")); v != "" {
		dbq = dbq.Where("device_id = ?", v)
	}
	if v := strings.TrimSpace(q.Get("boot_id")); v != "" {
		dbq = dbq.Where("boot_id = ?", v)
	}
	if v := strings.TrimSpace(q.Get("key")); v != "" {
		dbq = dbq.Where("event_key LIKE ?", "%"+v+"%")
	}
	switch strings.TrimSpace(q.Get("critical")) {
	case "1", "true":
		dbq = dbq.Where("critical = ?", true)
	case "0", "false":
		dbq = dbq.Where("critical = ?", false)
	}
	dbq = timeFilters(dbq, q)
	var total int64
	if err := dbq.Count(&total).Error; err != nil {
		writeManage(w, codeManageBad, "query failed", nil)
		return
	}
	var items []models.WAEvent
	if err := dbq.Order("id DESC").Limit(size).Offset((page - 1) * size).
		Find(&items).Error; err != nil {
		writeManage(w, codeManageBad, "query failed", nil)
		return
	}
	writeManage(w, codeManageOK, "ok", pageResult{Total: total, Page: page, PageSize: size, Items: items})
}

func (m *manageHandler) handleGaps(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeManage(w, codeManageBad, "method not allowed", nil)
		return
	}
	q := r.URL.Query()
	page, size := pageParams(q)
	dbq := m.db.Model(&models.WAGap{})
	if v := strings.TrimSpace(q.Get("device_id")); v != "" {
		dbq = dbq.Where("device_id = ?", v)
	}
	if v := strings.TrimSpace(q.Get("boot_id")); v != "" {
		dbq = dbq.Where("boot_id = ?", v)
	}
	switch strings.TrimSpace(q.Get("resolved")) {
	case "0", "false":
		dbq = dbq.Where("resolved_at IS NULL")
	case "1", "true":
		dbq = dbq.Where("resolved_at IS NOT NULL")
	}
	dbq = timeFiltersColumn(dbq, q, "detected_at")
	var total int64
	if err := dbq.Count(&total).Error; err != nil {
		writeManage(w, codeManageBad, "query failed", nil)
		return
	}
	var items []models.WAGap
	if err := dbq.Order("id DESC").Limit(size).Offset((page - 1) * size).
		Find(&items).Error; err != nil {
		writeManage(w, codeManageBad, "query failed", nil)
		return
	}
	writeManage(w, codeManageOK, "ok", pageResult{Total: total, Page: page, PageSize: size, Items: items})
}

type configPublishReq struct {
	TenantOrgID string          `json:"tenant_org_id"`
	DeviceID    string          `json:"device_id"`
	PublishedBy string          `json:"published_by"`
	Content     json.RawMessage `json:"content"`
}

// handleConfig 配置版本：GET 查询最新/指定版本，PUT 发布新版本。
func (m *manageHandler) handleConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		m.getConfig(w, r)
	case http.MethodPut, http.MethodPost:
		m.putConfig(w, r)
	default:
		writeManage(w, codeManageBad, "method not allowed", nil)
	}
}

func (m *manageHandler) getConfig(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	tenant := strings.TrimSpace(q.Get("tenant_org_id"))
	if tenant == "" {
		tenant = "default"
	}
	device := strings.TrimSpace(q.Get("device_id"))
	version := strings.TrimSpace(q.Get("version"))
	var cfg models.WAConfig
	var err error
	if version != "" {
		err = m.db.Where("tenant_org_id = ? AND device_id = ? AND version = ?",
			tenant, device, version).First(&cfg).Error
	} else {
		var found *models.WAConfig
		found, err = findActiveConfig(m.db, tenant, device)
		if err == nil {
			cfg = *found
		}
	}
	if err != nil {
		writeManage(w, codeManageBad, "config not found", nil)
		return
	}
	writeManage(w, codeManageOK, "ok", cfg)
}

func (m *manageHandler) putConfig(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, MaxConfigBytes+4096)
	var req configPublishReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeManage(w, codeManageBad, "bad json", nil)
		return
	}
	if len(req.Content) == 0 {
		writeManage(w, codeManageBad, "content required", nil)
		return
	}
	tenant := strings.TrimSpace(req.TenantOrgID)
	if tenant == "" {
		tenant = "default"
	}
	cfg, err := publishConfig(m.db, tenant, strings.TrimSpace(req.DeviceID),
		strings.TrimSpace(req.PublishedBy), req.Content)
	if err != nil {
		writeManage(w, codeManageBad, err.Error(), nil)
		return
	}
	writeManage(w, codeManageOK, "ok", map[string]interface{}{
		"version":       cfg.Version,
		"tenant_org_id": cfg.TenantOrgID,
		"device_id":     cfg.DeviceID,
		"active":        cfg.Active,
		"published_at":  cfg.PublishedAt,
	})
}

type gapResolveReq struct {
	ID uint64 `json:"id"`
}

// handleGapResolve 标记缺口已解决：POST /api/v1/wifiagent/gaps/resolve。
func (m *manageHandler) handleGapResolve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeManage(w, codeManageBad, "method not allowed", nil)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var req gapResolveReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == 0 {
		writeManage(w, codeManageBad, "id required", nil)
		return
	}
	now := time.Now()
	res := m.db.Model(&models.WAGap{}).
		Where("id = ? AND resolved_at IS NULL", req.ID).
		Update("resolved_at", now)
	if res.Error != nil {
		writeManage(w, codeManageBad, "update failed", nil)
		return
	}
	if res.RowsAffected == 0 {
		writeManage(w, codeManageBad, "not found or resolved", nil)
		return
	}
	writeManage(w, codeManageOK, "ok", map[string]interface{}{
		"id":          req.ID,
		"resolved_at": now,
	})
}

func batchFilters(dbq *gorm.DB, q url.Values) *gorm.DB {
	if v := strings.TrimSpace(q.Get("device_id")); v != "" {
		dbq = dbq.Where("device_id = ?", v)
	}
	if v := strings.TrimSpace(q.Get("boot_id")); v != "" {
		dbq = dbq.Where("boot_id = ?", v)
	}
	if v := strings.TrimSpace(q.Get("batch_type")); v != "" {
		dbq = dbq.Where("batch_type = ?", v)
	}
	if v := strings.TrimSpace(q.Get("tenant_org_id")); v != "" {
		dbq = dbq.Where("tenant_org_id = ?", v)
	}
	return timeFilters(dbq, q)
}

func timeFilters(dbq *gorm.DB, q url.Values) *gorm.DB {
	return timeFiltersColumn(dbq, q, "received_at")
}

func timeFiltersColumn(dbq *gorm.DB, q url.Values, column string) *gorm.DB {
	if v := strings.TrimSpace(q.Get("since")); v != "" {
		if ts, err := strconv.ParseInt(v, 10, 64); err == nil {
			dbq = dbq.Where(column+" >= ?", time.Unix(ts, 0))
		}
	}
	if v := strings.TrimSpace(q.Get("until")); v != "" {
		if ts, err := strconv.ParseInt(v, 10, 64); err == nil {
			dbq = dbq.Where(column+" <= ?", time.Unix(ts, 0))
		}
	}
	return dbq
}

func pageParams(q url.Values) (int, int) {
	page, _ := strconv.Atoi(q.Get("page"))
	if page <= 0 {
		page = 1
	}
	size, _ := strconv.Atoi(q.Get("page_size"))
	if size <= 0 {
		size = managePageDefault
	}
	if size > managePageMax {
		size = managePageMax
	}
	return page, size
}

func isTrue(v string) bool {
	v = strings.ToLower(strings.TrimSpace(v))
	return v == "1" || v == "true" || v == "yes"
}

func writeManage(w http.ResponseWriter, code int, msg string, body interface{}) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(api.NewResponse(code, msg, body))
}
