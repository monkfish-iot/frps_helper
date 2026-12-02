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
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"gorm.io/datatypes"
	"gorm.io/gorm"

	"frps_helper/models"
)

// MaxConfigBytes 单份配置上限（与设备 WA_CFG_MAX_BYTES 对齐）。
const MaxConfigBytes = 65536

// compactConfig 校验为 JSON 对象并生成紧凑内容与 sha256 版本号。
func compactConfig(content json.RawMessage) ([]byte, string, error) {
	trimmed := bytes.TrimSpace(content)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, "", errors.New("config content must be a JSON object")
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, trimmed); err != nil {
		return nil, "", err
	}
	if buf.Len() == 0 || buf.Len() > MaxConfigBytes {
		return nil, "", errors.New("config size invalid")
	}
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:]), nil
}

// findActiveConfig 优先设备级，其次租户级默认。
func findActiveConfig(db *gorm.DB, tenant, device string) (*models.WAConfig, error) {
	if device != "" {
		var cfg models.WAConfig
		err := db.Where("tenant_org_id = ? AND device_id = ? AND active = ?",
			tenant, device, true).
			Order("published_at DESC, id DESC").First(&cfg).Error
		if err == nil {
			return &cfg, nil
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, err
		}
	}
	var cfg models.WAConfig
	err := db.Where("tenant_org_id = ? AND device_id = ? AND active = ?",
		tenant, "", true).
		Order("published_at DESC, id DESC").First(&cfg).Error
	if err != nil {
		return nil, err
	}
	return &cfg, nil
}

// publishConfig 发布新版本：同作用域仅一个 active，版本号由内容决定。
func publishConfig(db *gorm.DB, tenant, device, by string, content json.RawMessage) (*models.WAConfig, error) {
	compact, version, err := compactConfig(content)
	if err != nil {
		return nil, err
	}
	tx := db.Begin()
	if tx.Error != nil {
		return nil, tx.Error
	}
	if err := tx.Model(&models.WAConfig{}).
		Where("tenant_org_id = ? AND device_id = ? AND active = ?", tenant, device, true).
		Update("active", false).Error; err != nil {
		tx.Rollback()
		return nil, err
	}

	var cfg models.WAConfig
	err = tx.Where("tenant_org_id = ? AND device_id = ? AND version = ?",
		tenant, device, version).First(&cfg).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		cfg = models.WAConfig{
			TenantOrgID: tenant,
			DeviceID:    device,
			Version:     version,
			Content:     datatypes.JSON(compact),
			Active:      true,
			PublishedBy: by,
		}
		if err := tx.Create(&cfg).Error; err != nil {
			tx.Rollback()
			return nil, err
		}
	} else if err != nil {
		tx.Rollback()
		return nil, err
	} else {
		updates := map[string]interface{}{"active": true}
		if strings.TrimSpace(by) != "" {
			updates["published_by"] = by
		}
		if err := tx.Model(&cfg).Updates(updates).Error; err != nil {
			tx.Rollback()
			return nil, err
		}
		cfg.Active = true
	}
	if err := tx.Commit().Error; err != nil {
		return nil, err
	}
	return &cfg, nil
}

// etagMatch 匹配 If-None-Match（兼容弱校验与引号）。
func etagMatch(r *http.Request, version string) bool {
	if r == nil || version == "" {
		return false
	}
	for _, raw := range r.Header.Values("If-None-Match") {
		for _, part := range strings.Split(raw, ",") {
			v := strings.TrimSpace(part)
			v = strings.TrimPrefix(v, "W/")
			v = strings.Trim(v, `"`)
			if v == version {
				return true
			}
		}
	}
	return false
}
