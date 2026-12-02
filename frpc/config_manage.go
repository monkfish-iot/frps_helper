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
	"crypto/rand"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"frps_helper/models"
	"frps_helper/pkg/logger"

	"gorm.io/gorm"
)

// 配置管理存储接口（内部，供 MonkFish-UI 调用）：
//   GET    /api/v1/config/snapshots?device_id=&page=&page_size=  快照列表（不含 content）
//   POST   /api/v1/config/snapshots                              创建快照（sha256 去重 + 按策略裁剪保留份数）
//   GET    /api/v1/config/snapshots/{snapshot_id}                快照详情（含 content）
//   DELETE /api/v1/config/snapshots/{snapshot_id}                删除快照
//   GET    /api/v1/config/items?device_id=                       关键项状态列表
//   PUT    /api/v1/config/items                                  批量 upsert 关键项状态
//   GET    /api/v1/config/policy/{device_id}                     读取策略（不存在返回默认值）
//   PUT    /api/v1/config/policy/{device_id}                     更新策略

// defaultSnapshotRetain 默认快照保留份数（策略表无记录时）
const defaultSnapshotRetain = 10

// newSnapshotUUID 生成 UUID v4（crypto/rand，零依赖）
func newSnapshotUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// 兜底：时间戳纳秒，几乎不可能走到
		return fmt.Sprintf("snap-%d", time.Now().UnixNano())
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// handleConfigSnapshots /api/v1/config/snapshots 分发（列表/创建）
func (s *Server) handleConfigSnapshots(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.handleListConfigSnapshots(w, r)
	case http.MethodPost:
		s.handleCreateConfigSnapshot(w, r)
	default:
		s.writeDeviceResp(w, codeBadParam, "method not allowed", nil)
	}
}

// handleConfigSnapshotByID /api/v1/config/snapshots/{snapshot_id} 分发（详情/删除）
func (s *Server) handleConfigSnapshotByID(w http.ResponseWriter, r *http.Request) {
	snapshotID := strings.TrimPrefix(r.URL.Path, "/api/v1/config/snapshots/")
	snapshotID = strings.Trim(strings.TrimSpace(snapshotID), "/")
	if snapshotID == "" {
		s.writeDeviceResp(w, codeBadParam, "snapshot_id is required", nil)
		return
	}
	switch r.Method {
	case http.MethodGet:
		var snap models.DeviceConfigSnapshot
		if err := s.db.Where("snapshot_id = ?", snapshotID).First(&snap).Error; err != nil {
			if err == gorm.ErrRecordNotFound {
				s.writeDeviceResp(w, codeBadParam, "snapshot not found", nil)
				return
			}
			logger.Errorf("[FRPC CONFIG] get snapshot failed: snapshot_id=%s err=%v", snapshotID, err)
			s.writeDeviceResp(w, codeInternal, "internal error", nil)
			return
		}
		s.writeDeviceResp(w, codeOK, "ok", snap)
	case http.MethodDelete:
		res := s.db.Where("snapshot_id = ?", snapshotID).Delete(&models.DeviceConfigSnapshot{})
		if res.Error != nil {
			logger.Errorf("[FRPC CONFIG] delete snapshot failed: snapshot_id=%s err=%v", snapshotID, res.Error)
			s.writeDeviceResp(w, codeInternal, "internal error", nil)
			return
		}
		if res.RowsAffected == 0 {
			s.writeDeviceResp(w, codeBadParam, "snapshot not found", nil)
			return
		}
		logger.Infof("[FRPC CONFIG] snapshot deleted: snapshot_id=%s", snapshotID)
		s.writeDeviceResp(w, codeOK, "ok", map[string]interface{}{"deleted": true})
	default:
		s.writeDeviceResp(w, codeBadParam, "method not allowed", nil)
	}
}

// handleListConfigSnapshots 分页列出指定设备的快照（不返回 content 大字段）
func (s *Server) handleListConfigSnapshots(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	deviceID := strings.TrimSpace(q.Get("device_id"))
	if deviceID == "" {
		s.writeDeviceResp(w, codeBadParam, "device_id is required", nil)
		return
	}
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

	dbq := s.db.Model(&models.DeviceConfigSnapshot{}).Where("device_id = ?", deviceID)

	var total int64
	if err := dbq.Count(&total).Error; err != nil {
		logger.Errorf("[FRPC CONFIG] snapshot count failed: device_id=%s err=%v", deviceID, err)
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}

	var items []models.DeviceConfigSnapshot
	if err := dbq.Select("id", "tenant_org_id", "device_id", "snapshot_id", "sha256",
		"size", "package_count", "firmware", "model", "source", "status", "captured_at", "created_at").
		Order("captured_at DESC, id DESC").
		Offset((page - 1) * pageSize).
		Limit(pageSize).
		Find(&items).Error; err != nil {
		logger.Errorf("[FRPC CONFIG] snapshot list failed: device_id=%s err=%v", deviceID, err)
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}

	s.writeDeviceResp(w, codeOK, "ok", map[string]interface{}{
		"total":     total,
		"page":      page,
		"page_size": pageSize,
		"items":     items,
	})
}

// createConfigSnapshotRequest 创建快照请求
type createConfigSnapshotRequest struct {
	TenantOrgID  string `json:"tenant_org_id"`
	DeviceID     string `json:"device_id"`
	Content      string `json:"content"`
	SHA256       string `json:"sha256"`
	Size         int    `json:"size"`
	PackageCount int    `json:"package_count"`
	Firmware     string `json:"firmware"`
	Model        string `json:"model"`
	Source       string `json:"source"`
	CapturedAt   string `json:"captured_at"` // RFC3339，空则用当前时间
}

// handleCreateConfigSnapshot 创建快照：
//  1. 同设备同 sha256 → 复用已有记录（不新增），返回该记录；
//  2. 新增后按设备策略 retain_snapshots（默认 10）裁剪最旧快照。
func (s *Server) handleCreateConfigSnapshot(w http.ResponseWriter, r *http.Request) {
	var req createConfigSnapshotRequest
	if err := decodeJSON(r, &req); err != nil {
		s.writeDeviceResp(w, codeBadParam, "invalid JSON: "+err.Error(), nil)
		return
	}
	req.DeviceID = strings.TrimSpace(req.DeviceID)
	if req.DeviceID == "" {
		s.writeDeviceResp(w, codeBadParam, "device_id is required", nil)
		return
	}
	if req.Content == "" {
		s.writeDeviceResp(w, codeBadParam, "content is required", nil)
		return
	}
	if req.Source == "" {
		req.Source = models.SnapshotSourceManual
	}
	capturedAt := time.Now()
	if req.CapturedAt != "" {
		if t, err := time.Parse(time.RFC3339, req.CapturedAt); err == nil {
			capturedAt = t
		}
	}
	if req.Size <= 0 {
		req.Size = len(req.Content)
	}

	// sha256 去重：同设备同指纹直接返回已有记录
	if req.SHA256 != "" {
		var existing models.DeviceConfigSnapshot
		if err := s.db.Where("device_id = ? AND sha256 = ?", req.DeviceID, req.SHA256).
			First(&existing).Error; err == nil {
			s.writeDeviceResp(w, codeOK, "ok", map[string]interface{}{
				"deduplicated": true,
				"snapshot":     existing,
			})
			return
		}
	}

	snap := models.DeviceConfigSnapshot{
		TenantOrgID:  req.TenantOrgID,
		DeviceID:     req.DeviceID,
		SnapshotID:   newSnapshotUUID(),
		Content:      req.Content,
		SHA256:       req.SHA256,
		Size:         req.Size,
		PackageCount: req.PackageCount,
		Firmware:     req.Firmware,
		Model:        req.Model,
		Source:       req.Source,
		Status:       models.SnapshotStatusCaptured,
		CapturedAt:   capturedAt,
	}
	if err := s.db.Create(&snap).Error; err != nil {
		logger.Errorf("[FRPC CONFIG] create snapshot failed: device_id=%s err=%v", req.DeviceID, err)
		s.writeDeviceResp(w, codeInternal, "internal error", nil)
		return
	}
	logger.Infof("[FRPC CONFIG] snapshot created: device_id=%s snapshot_id=%s source=%s size=%d",
		req.DeviceID, snap.SnapshotID, snap.Source, snap.Size)

	// 按策略裁剪保留份数
	retain := s.snapshotRetainFor(req.DeviceID)
	s.pruneSnapshots(req.DeviceID, retain)

	s.writeDeviceResp(w, codeOK, "ok", map[string]interface{}{
		"deduplicated": false,
		"snapshot":     snap,
	})
}

// snapshotRetainFor 读取设备策略的 retain_snapshots；无策略或值非法时返回默认值
func (s *Server) snapshotRetainFor(deviceID string) int {
	var p models.DeviceConfigPolicy
	if err := s.db.Where("device_id = ?", deviceID).First(&p).Error; err != nil {
		return defaultSnapshotRetain
	}
	if p.RetainSnapshots <= 0 {
		return defaultSnapshotRetain
	}
	return p.RetainSnapshots
}

// pruneSnapshots 删除设备超出保留份数的最旧快照
func (s *Server) pruneSnapshots(deviceID string, retain int) {
	var ids []uint
	if err := s.db.Model(&models.DeviceConfigSnapshot{}).
		Where("device_id = ?", deviceID).
		Order("captured_at DESC, id DESC").
		Limit(-1).
		Pluck("id", &ids).Error; err != nil {
		logger.Errorf("[FRPC CONFIG] prune query failed: device_id=%s err=%v", deviceID, err)
		return
	}
	if len(ids) <= retain {
		return
	}
	stale := ids[retain:]
	if err := s.db.Where("id IN ?", stale).Delete(&models.DeviceConfigSnapshot{}).Error; err != nil {
		logger.Errorf("[FRPC CONFIG] prune delete failed: device_id=%s err=%v", deviceID, err)
		return
	}
	logger.Infof("[FRPC CONFIG] snapshots pruned: device_id=%s removed=%d retain=%d", deviceID, len(stale), retain)
}

// upsertConfigItemsRequest 批量 upsert 关键项状态请求
type upsertConfigItemsRequest struct {
	TenantOrgID string                    `json:"tenant_org_id"`
	DeviceID    string                    `json:"device_id"`
	Items       []models.DeviceConfigItem `json:"items"`
}

// handleConfigItems GET 列表 / PUT 批量 upsert
func (s *Server) handleConfigItems(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		deviceID := strings.TrimSpace(r.URL.Query().Get("device_id"))
		if deviceID == "" {
			s.writeDeviceResp(w, codeBadParam, "device_id is required", nil)
			return
		}
		var items []models.DeviceConfigItem
		if err := s.db.Where("device_id = ?", deviceID).
			Order("item_key ASC").
			Find(&items).Error; err != nil {
			logger.Errorf("[FRPC CONFIG] items list failed: device_id=%s err=%v", deviceID, err)
			s.writeDeviceResp(w, codeInternal, "internal error", nil)
			return
		}
		s.writeDeviceResp(w, codeOK, "ok", map[string]interface{}{
			"total": len(items),
			"items": items,
		})
	case http.MethodPut:
		var req upsertConfigItemsRequest
		if err := decodeJSON(r, &req); err != nil {
			s.writeDeviceResp(w, codeBadParam, "invalid JSON: "+err.Error(), nil)
			return
		}
		req.DeviceID = strings.TrimSpace(req.DeviceID)
		if req.DeviceID == "" {
			s.writeDeviceResp(w, codeBadParam, "device_id is required", nil)
			return
		}
		now := time.Now()
		for i := range req.Items {
			it := &req.Items[i]
			it.ID = 0
			it.DeviceID = req.DeviceID
			if it.TenantOrgID == "" {
				it.TenantOrgID = req.TenantOrgID
			}
			if it.ItemKey == "" {
				continue
			}
			var existing models.DeviceConfigItem
			err := s.db.Where("device_id = ? AND item_key = ?", req.DeviceID, it.ItemKey).
				First(&existing).Error
			if err == gorm.ErrRecordNotFound {
				it.CreatedAt = now
				it.UpdatedAt = now
				if cerr := s.db.Create(it).Error; cerr != nil {
					logger.Errorf("[FRPC CONFIG] item create failed: device_id=%s key=%s err=%v",
						req.DeviceID, it.ItemKey, cerr)
				}
			} else if err == nil {
				updates := map[string]interface{}{
					"value":          it.Value,
					"expected_value": it.ExpectedValue,
					"status":         it.Status,
					"checked_at":     it.CheckedAt,
					"repaired_at":    it.RepairedAt,
					"last_error":     it.LastError,
					"updated_at":     now,
				}
				if uerr := s.db.Model(&existing).Updates(updates).Error; uerr != nil {
					logger.Errorf("[FRPC CONFIG] item update failed: device_id=%s key=%s err=%v",
						req.DeviceID, it.ItemKey, uerr)
				}
			} else {
				logger.Errorf("[FRPC CONFIG] item query failed: device_id=%s key=%s err=%v",
					req.DeviceID, it.ItemKey, err)
			}
		}
		s.writeDeviceResp(w, codeOK, "ok", map[string]interface{}{"upserted": len(req.Items)})
	default:
		s.writeDeviceResp(w, codeBadParam, "method not allowed", nil)
	}
}

// handleConfigPolicy /api/v1/config/policy/{device_id} GET 读取（无记录返回默认） / PUT 更新
func (s *Server) handleConfigPolicy(w http.ResponseWriter, r *http.Request) {
	deviceID := strings.TrimPrefix(r.URL.Path, "/api/v1/config/policy/")
	deviceID = strings.Trim(strings.TrimSpace(deviceID), "/")
	if deviceID == "" {
		s.writeDeviceResp(w, codeBadParam, "device_id is required", nil)
		return
	}

	switch r.Method {
	case http.MethodGet:
		p := s.policyOrDefault(deviceID)
		s.writeDeviceResp(w, codeOK, "ok", p)
	case http.MethodPut, http.MethodPost:
		var req models.DeviceConfigPolicy
		if err := decodeJSON(r, &req); err != nil {
			s.writeDeviceResp(w, codeBadParam, "invalid JSON: "+err.Error(), nil)
			return
		}
		existing := s.policyOrDefault(deviceID)
		existing.SnapshotEnabled = req.SnapshotEnabled
		existing.CheckEnabled = req.CheckEnabled
		existing.AutoRepair = req.AutoRepair
		if req.CheckInterval > 0 {
			existing.CheckInterval = req.CheckInterval
		}
		if req.RetainSnapshots > 0 {
			existing.RetainSnapshots = req.RetainSnapshots
		}
		if req.TenantOrgID != "" {
			existing.TenantOrgID = req.TenantOrgID
		}
		if existing.ID == 0 {
			if err := s.db.Create(existing).Error; err != nil {
				logger.Errorf("[FRPC CONFIG] policy create failed: device_id=%s err=%v", deviceID, err)
				s.writeDeviceResp(w, codeInternal, "internal error", nil)
				return
			}
		} else {
			if err := s.db.Save(existing).Error; err != nil {
				logger.Errorf("[FRPC CONFIG] policy save failed: device_id=%s err=%v", deviceID, err)
				s.writeDeviceResp(w, codeInternal, "internal error", nil)
				return
			}
		}
		logger.Infof("[FRPC CONFIG] policy updated: device_id=%s snapshot=%d check=%d auto_repair=%d interval=%d retain=%d",
			deviceID, existing.SnapshotEnabled, existing.CheckEnabled, existing.AutoRepair,
			existing.CheckInterval, existing.RetainSnapshots)
		s.writeDeviceResp(w, codeOK, "ok", existing)
	default:
		s.writeDeviceResp(w, codeBadParam, "method not allowed", nil)
	}
}

// policyOrDefault 读取设备策略，无记录时返回带默认值的内存对象（不落库）
func (s *Server) policyOrDefault(deviceID string) *models.DeviceConfigPolicy {
	var p models.DeviceConfigPolicy
	if err := s.db.Where("device_id = ?", deviceID).First(&p).Error; err != nil {
		return &models.DeviceConfigPolicy{
			DeviceID:        deviceID,
			SnapshotEnabled: 1,
			CheckEnabled:    1,
			AutoRepair:      0,
			CheckInterval:   3600,
			RetainSnapshots: defaultSnapshotRetain,
		}
	}
	return &p
}
