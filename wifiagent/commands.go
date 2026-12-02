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
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"gorm.io/datatypes"
	"gorm.io/gorm"

	"frps_helper/internal/metrics"
	"frps_helper/models"
	"frps_helper/pkg/logger"
)

const (
	commandPending  = "pending"
	commandSent     = "sent"
	commandDone     = "done"
	commandFailed   = "failed"
	commandExpired  = "expired"
	commandRejected = "rejected"

	commandMaxPending  = 8
	commandTTLDefault  = 120
	commandTTLMin      = 30
	commandTTLMax      = 3600
	scanMinIntervalSec = 900
	probeMinInterval   = 60 * time.Second
)

type commandView struct {
	ID        uint64          `json:"id"`
	Kind      string          `json:"kind"`
	Params    json.RawMessage `json:"params"`
	ExpiresAt time.Time       `json:"expires_at"`
}

func kindInterval(kind string) time.Duration {
	switch kind {
	case "scan":
		return scanMinIntervalSec * time.Second
	case "probe":
		return probeMinInterval
	default:
		return 0
	}
}

// expireCommands 懒清理超时命令（pending/sent -> expired）。
func expireCommands(db *gorm.DB, deviceID string) {
	q := db.Model(&models.WACommand{}).
		Where("expires_at < ? AND state IN ?", time.Now(),
			[]string{commandPending, commandSent})
	if deviceID != "" {
		q = q.Where("device_id = ?", deviceID)
	}
	if err := q.Update("state", commandExpired).Error; err != nil {
		logger.Warnf("wifiagent command expire failed: %v", err)
	}
}

// handleCommands 设备拉取待执行命令：GET /api/wifiagent/v1/commands。
func (h *Handler) handleCommands(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, -1005, "method not allowed", nil)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, -1000, "read body", nil)
		return
	}
	dev, err := h.auth.Authenticate(r, body)
	if err != nil {
		h.logAuthFailure(err)
		writeJSON(w, http.StatusUnauthorized, -1001, "unauthorized", nil)
		return
	}
	expireCommands(h.db, dev.DeviceID)
	now := time.Now()
	var items []models.WACommand
	if err := h.db.Where("device_id = ? AND state = ? AND expires_at >= ?",
		dev.DeviceID, commandPending, now).
		Order("id ASC").Limit(commandMaxPending).Find(&items).Error; err != nil {
		writeJSON(w, http.StatusInternalServerError, -1500, "query failed", nil)
		return
	}
	views := make([]commandView, 0, len(items))
	for i := range items {
		sentNow := now
		h.db.Model(&models.WACommand{}).
			Where("id = ? AND state = ?", items[i].ID, commandPending).
			Updates(map[string]interface{}{"state": commandSent, "sent_at": sentNow})
		views = append(views, commandView{
			ID:        items[i].ID,
			Kind:      items[i].Kind,
			Params:    json.RawMessage(items[i].Params),
			ExpiresAt: items[i].ExpiresAt,
		})
	}
	writeJSON(w, http.StatusOK, 0, "ok", map[string]interface{}{"items": views})
}

// handleCommandResult 设备回执：POST /api/wifiagent/v1/commands/{id}/result。
func (h *Handler) handleCommandResult(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, -1005, "method not allowed", nil)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, PathPrefix+"/commands/")
	if !strings.HasSuffix(rest, "/result") {
		writeJSON(w, http.StatusNotFound, -1404, "not found", nil)
		return
	}
	idRaw := strings.TrimSuffix(rest, "/result")
	id, err := strconv.ParseUint(idRaw, 10, 64)
	if err != nil || id == 0 {
		writeJSON(w, http.StatusBadRequest, -1002, "bad id", nil)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, -1000, "read body", nil)
		return
	}
	dev, err := h.auth.Authenticate(r, body)
	if err != nil {
		h.logAuthFailure(err)
		writeJSON(w, http.StatusUnauthorized, -1001, "unauthorized", nil)
		return
	}
	var req struct {
		State  string          `json:"state"`
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, -1002, "bad json", nil)
		return
	}
	state := strings.ToLower(strings.TrimSpace(req.State))
	if state != commandDone && state != commandFailed {
		writeJSON(w, http.StatusBadRequest, -1002, "state invalid", nil)
		return
	}
	var cmd models.WACommand
	if err := h.db.Where("id = ? AND device_id = ?", id, dev.DeviceID).
		First(&cmd).Error; err != nil {
		writeJSON(w, http.StatusNotFound, -1404, "not found", nil)
		return
	}
	now := time.Now()
	res := h.db.Model(&models.WACommand{}).
		Where("id = ? AND device_id = ? AND state IN ?", id, dev.DeviceID,
			[]string{commandPending, commandSent}).
		Updates(map[string]interface{}{
			"state":       state,
			"result":      datatypes.JSON(req.Result),
			"finished_at": now,
		})
	if res.Error != nil {
		writeJSON(w, http.StatusInternalServerError, -1500, "update failed", nil)
		return
	}
	if res.RowsAffected == 0 {
		writeJSON(w, http.StatusConflict, -1006, "state conflict", nil)
		return
	}
	metrics.WACommandTotal.WithLabelValues(cmd.Kind, state).Inc()
	writeJSON(w, http.StatusOK, 0, "ok", map[string]interface{}{"id": id, "state": state})
}

type commandIssueReq struct {
	DeviceID   string          `json:"device_id"`
	Kind       string          `json:"kind"`
	Params     json.RawMessage `json:"params"`
	TTLSeconds int             `json:"ttl_s"`
	IssuedBy   string          `json:"issued_by"`
}

// handleCommands 管理面：GET 列表 / POST 下发。
func (m *manageHandler) handleCommands(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		m.listCommands(w, r)
	case http.MethodPost:
		m.issueCommand(w, r)
	default:
		writeManage(w, codeManageBad, "method not allowed", nil)
	}
}

func (m *manageHandler) issueCommand(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	var req commandIssueReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeManage(w, codeManageBad, "bad json", nil)
		return
	}
	deviceID := strings.TrimSpace(req.DeviceID)
	if deviceID == "" {
		writeManage(w, codeManageBad, "device_id required", nil)
		return
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if kind == "" {
		writeManage(w, codeManageBad, "kind required", nil)
		return
	}
	var dev models.Device
	if err := m.db.Where("device_id = ? AND deleted_at IS NULL", deviceID).
		First(&dev).Error; err != nil {
		writeManage(w, codeManageBad, "device not found", nil)
		return
	}
	tenant := dev.TenantOrgID
	if tenant == "" {
		tenant = "default"
	}
	now := time.Now()
	params := req.Params
	if len(params) == 0 {
		params = json.RawMessage("{}")
	}

	// P3 写动作：仅审计拒绝，不落可执行队列。
	if kind != "scan" && kind != "probe" {
		rej := models.WACommand{
			DeviceID:    deviceID,
			TenantOrgID: tenant,
			Kind:        kind,
			Params:      datatypes.JSON(params),
			State:       commandRejected,
			IssuedBy:    req.IssuedBy,
			CreatedAt:   now,
			ExpiresAt:   now,
		}
		if err := m.db.Create(&rej).Error; err != nil {
			writeManage(w, codeManageBad, "record failed", nil)
			return
		}
		metrics.WACommandTotal.WithLabelValues(kind, commandRejected).Inc()
		writeManage(w, -1007, "action not allowed (P1 read-only)", nil)
		return
	}

	// 限流：同设备同 kind 在窗口内已有命令。
	window := kindInterval(kind)
	var recent int64
	if err := m.db.Model(&models.WACommand{}).
		Where("device_id = ? AND kind = ? AND state IN ? AND created_at >= ?",
			deviceID, kind,
			[]string{commandPending, commandSent, commandDone, commandFailed},
			now.Add(-window)).
		Count(&recent).Error; err != nil {
		writeManage(w, codeManageBad, "query failed", nil)
		return
	}
	if recent > 0 {
		writeManage(w, -1008, "rate limited", nil)
		return
	}
	var pending int64
	if err := m.db.Model(&models.WACommand{}).
		Where("device_id = ? AND state IN ?", deviceID,
			[]string{commandPending, commandSent}).
		Count(&pending).Error; err != nil {
		writeManage(w, codeManageBad, "query failed", nil)
		return
	}
	if pending >= commandMaxPending {
		writeManage(w, -1009, "queue full", nil)
		return
	}
	ttl := req.TTLSeconds
	if ttl <= 0 {
		ttl = commandTTLDefault
	}
	if ttl < commandTTLMin {
		ttl = commandTTLMin
	}
	if ttl > commandTTLMax {
		ttl = commandTTLMax
	}
	cmd := models.WACommand{
		DeviceID:    deviceID,
		TenantOrgID: tenant,
		Kind:        kind,
		Params:      datatypes.JSON(params),
		State:       commandPending,
		IssuedBy:    req.IssuedBy,
		CreatedAt:   now,
		ExpiresAt:   now.Add(time.Duration(ttl) * time.Second),
	}
	if err := m.db.Create(&cmd).Error; err != nil {
		writeManage(w, codeManageBad, "create failed", nil)
		return
	}
	metrics.WACommandTotal.WithLabelValues(kind, commandPending).Inc()
	writeManage(w, codeManageOK, "ok", map[string]interface{}{
		"id":         cmd.ID,
		"state":      cmd.State,
		"expires_at": cmd.ExpiresAt,
	})
}

func (m *manageHandler) listCommands(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page, size := pageParams(q)
	deviceID := strings.TrimSpace(q.Get("device_id"))
	expireCommands(m.db, deviceID)
	dbq := m.db.Model(&models.WACommand{})
	if deviceID != "" {
		dbq = dbq.Where("device_id = ?", deviceID)
	}
	if v := strings.TrimSpace(q.Get("state")); v != "" {
		dbq = dbq.Where("state = ?", v)
	}
	if v := strings.TrimSpace(q.Get("kind")); v != "" {
		dbq = dbq.Where("kind = ?", v)
	}
	var total int64
	if err := dbq.Count(&total).Error; err != nil {
		writeManage(w, codeManageBad, "query failed", nil)
		return
	}
	var items []models.WACommand
	if err := dbq.Order("id DESC").Limit(size).Offset((page - 1) * size).
		Find(&items).Error; err != nil {
		writeManage(w, codeManageBad, "query failed", nil)
		return
	}
	writeManage(w, codeManageOK, "ok", pageResult{
		Total: total, Page: page, PageSize: size, Items: items,
	})
}
