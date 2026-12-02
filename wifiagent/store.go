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
	"errors"
	"time"

	"gorm.io/datatypes"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"frps_helper/internal/metrics"
	"frps_helper/models"
)

// ErrConflict 同一 batch_id 对应不同内容。
var ErrConflict = errors.New("wifiagent: batch conflict")

// process 幂等落库：批次 + 事件 + 设备水位（单事务）。
func (h *Handler) process(deviceID, tenant, batchID string,
	env *batchEnvelope, raw []byte) (uint64, bool, error) {
	digest := sha256Hex(raw)
	now := time.Now()

	tx := h.db.Begin()
	if tx.Error != nil {
		return 0, false, tx.Error
	}

	var prev models.WABatch
	err := tx.Where("batch_id = ?", batchID).First(&prev).Error
	if err == nil {
		if prev.Digest != digest {
			tx.Rollback()
			return 0, false, ErrConflict
		}
		if err := tx.Commit().Error; err != nil {
			return 0, false, err
		}
		return prev.SeqTo, true, nil
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		tx.Rollback()
		return 0, false, err
	}

	batch := models.WABatch{
		BatchID:     batchID,
		DeviceID:    deviceID,
		TenantOrgID: tenant,
		BootID:      env.BootID,
		BatchType:   env.BatchType,
		SeqFrom:     env.SeqFrom,
		SeqTo:       env.SeqTo,
		Digest:      digest,
		Payload:     datatypes.JSON(env.Payload),
		Size:        len(raw),
		TSDevice:    env.TSDevice,
		TSQuality:   env.TSQuality,
	}
	if err := tx.Create(&batch).Error; err != nil {
		tx.Rollback()
		// 并发重复：另一事务已插入同一 batch_id。
		var raced models.WABatch
		if h.db.Where("batch_id = ?", batchID).First(&raced).Error == nil &&
			raced.Digest == digest {
			return raced.SeqTo, true, nil
		}
		return 0, false, err
	}

	var state models.WADeviceState
	err = tx.Where("device_id = ?", deviceID).First(&state).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		state = models.WADeviceState{
			DeviceID:    deviceID,
			TenantOrgID: tenant,
			BootID:      env.BootID,
			LastSeq:     0,
			LastSeen:    now,
		}
		if err := tx.Create(&state).Error; err != nil {
			tx.Rollback()
			return 0, false, err
		}
	} else if err != nil {
		tx.Rollback()
		return 0, false, err
	} else if state.BootID != env.BootID {
		// 设备重启：水位按新 boot 重新累计。
		state.LastSeq = 0
	}

	if env.SeqFrom > state.LastSeq+1 {
		gap := models.WAGap{
			DeviceID:   deviceID,
			BootID:     env.BootID,
			FromSeq:    state.LastSeq + 1,
			ToSeq:      env.SeqFrom - 1,
			DetectedAt: now,
		}
		if err := tx.Create(&gap).Error; err != nil {
			tx.Rollback()
			return 0, false, err
		}
		metrics.WASeqGapTotal.Inc()
	}
	if env.SeqTo > state.LastSeq {
		state.LastSeq = env.SeqTo
	}
	state.BootID = env.BootID
	state.LastBatchID = batchID
	state.LastSeen = now
	if state.TenantOrgID == "" {
		state.TenantOrgID = tenant
	}
	if err := tx.Save(&state).Error; err != nil {
		tx.Rollback()
		return 0, false, err
	}

	if env.BatchType == "event" {
		ev := models.WAEvent{
			DeviceID: deviceID,
			BootID:   env.BootID,
			Seq:      env.SeqTo,
			Key:      env.Key,
			Critical: env.Critical,
			Payload:  datatypes.JSON(env.Payload),
			TSDevice: env.TSDevice,
		}
		if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&ev).Error; err != nil {
			tx.Rollback()
			return 0, false, err
		}
	}

	if err := tx.Commit().Error; err != nil {
		return 0, false, err
	}
	return env.SeqTo, false, nil
}

// recordGap 记录设备上报的缺口（幂等：同范围未解决缺口只保留一条）。
func recordGap(db *gorm.DB, deviceID, bootID string, from, to uint64) error {
	var count int64
	if err := db.Model(&models.WAGap{}).
		Where("device_id = ? AND boot_id = ? AND from_seq = ? AND to_seq = ? AND resolved_at IS NULL",
			deviceID, bootID, from, to).
		Count(&count).Error; err != nil {
		return err
	}
	if count > 0 {
		return nil
	}
	gap := models.WAGap{
		DeviceID:   deviceID,
		BootID:     bootID,
		FromSeq:    from,
		ToSeq:      to,
		DetectedAt: time.Now(),
	}
	if err := db.Create(&gap).Error; err != nil {
		return err
	}
	metrics.WASeqGapTotal.Inc()
	return nil
}
