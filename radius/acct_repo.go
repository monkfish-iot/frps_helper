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
	"errors"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"frps_helper/models"
)

// ErrSessionNotFound 会话不存在（Start 丢失/已归档后收到 Interim/Stop）
var ErrSessionNotFound = errors.New("acct session not found")

// AcctRepository 记账数据访问（radius_acct_session / history 纯会话记录）。
// Start 创建、Interim 更新累计值、Stop/超时归档 history 后删除在线行。
type AcctRepository interface {
	// StartSession 创建会话；同 (nas, session_id) 已在线时幂等返回 created=false。
	StartSession(s *models.RadiusAcctSession) (created bool, err error)
	// ApplyInterim 更新会话累计值（纯记录，无扣费）。
	ApplyInterim(nasIdentifier, acctSessionID string, curTime, curIn, curOut int64, updateTime time.Time) error
	// StopSession 归档 history、删除在线行。
	StopSession(nasIdentifier, acctSessionID string, curTime, curIn, curOut int64, stopTime time.Time, terminateCause uint32) error
	// FindExpiredSessions 查询超时未更新的在线会话
	FindExpiredSessions(threshold time.Time) ([]models.RadiusAcctSession, error)
	// ListActiveByUsername 查询某用户名当前在线会话（acct_start_time 升序），
	// 用于认证放行时按并发上限判定设备将踢除的最早会话。
	ListActiveByUsername(username string) ([]models.RadiusAcctSession, error)
	// ArchiveSession 超时会话归档（terminate_cause 固定 999）
	ArchiveSession(s *models.RadiusAcctSession, stopTime time.Time) error
}

type acctRepo struct {
	db *gorm.DB
}

// NewAcctRepo 创建记账数据访问
func NewAcctRepo(db *gorm.DB) AcctRepository {
	return &acctRepo{db: db}
}

func newID() string {
	id, err := uuid.NewV7()
	if err != nil {
		// UUIDv7 失败（时钟回退等极端情况）降级 v4，主键唯一性必须保证
		return uuid.Must(uuid.NewRandom()).String()
	}
	return id.String()
}

func (r *acctRepo) StartSession(s *models.RadiusAcctSession) (bool, error) {
	if s.ID == "" {
		s.ID = newID()
	}
	// ON CONFLICT DO NOTHING：Start 重传/重复上报幂等
	res := r.db.Clauses(clause.OnConflict{DoNothing: true}).Create(s)
	if res.Error != nil {
		return false, res.Error
	}
	return res.RowsAffected > 0, nil
}

func (r *acctRepo) ApplyInterim(nasIdentifier, acctSessionID string, curTime, curIn, curOut int64, updateTime time.Time) error {
	res := r.db.Model(&models.RadiusAcctSession{}).
		Where("nas_identifier = ? AND acct_session_id = ?", nasIdentifier, acctSessionID).
		Updates(map[string]interface{}{
			"acct_session_time":  curTime,
			"acct_input_octets":  curIn,
			"acct_output_octets": curOut,
			"acct_update_time":   updateTime,
		})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrSessionNotFound
	}
	return nil
}

// StopSession 归档 history 并删除在线行（单事务）。
// 未知会话返回 ErrSessionNotFound：Start 丢失时无归档基线，只回响应。
func (r *acctRepo) StopSession(nasIdentifier, acctSessionID string, curTime, curIn, curOut int64, stopTime time.Time, terminateCause uint32) error {
	tx := r.db.Begin()
	if tx.Error != nil {
		return tx.Error
	}
	defer func() {
		if rec := recover(); rec != nil {
			tx.Rollback()
			panic(rec)
		}
	}()

	var sess models.RadiusAcctSession
	err := tx.Where("nas_identifier = ? AND acct_session_id = ?", nasIdentifier, acctSessionID).
		First(&sess).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		tx.Rollback()
		return ErrSessionNotFound
	}
	if err != nil {
		tx.Rollback()
		return err
	}

	hist := models.RadiusAcctSessionHistory{
		ID:                 newID(),
		NasIdentifier:      sess.NasIdentifier,
		AcctSessionID:      sess.AcctSessionID,
		Username:           sess.Username,
		CallingStationID:   sess.CallingStationID,
		CalledStationID:    sess.CalledStationID,
		FramedIPAddress:    sess.FramedIPAddress,
		AcctSessionTime:    curTime,
		AcctInputOctets:    curIn,
		AcctOutputOctets:   curOut,
		AcctStartTime:      sess.AcctStartTime,
		AcctUpdateTime:     stopTime,
		AcctStopTime:       stopTime,
		AcctTerminateCause: terminateCause,
	}
	if err := tx.Create(&hist).Error; err != nil {
		tx.Rollback()
		return err
	}
	if err := tx.Where("id = ?", sess.ID).Delete(&models.RadiusAcctSession{}).Error; err != nil {
		tx.Rollback()
		return err
	}

	return tx.Commit().Error
}

func (r *acctRepo) FindExpiredSessions(threshold time.Time) ([]models.RadiusAcctSession, error) {
	var sessions []models.RadiusAcctSession
	err := r.db.Where("acct_update_time < ?", threshold).Find(&sessions).Error
	return sessions, err
}

// ListActiveByUsername 按用户名查在线会话，acct_start_time 升序（最早的在前）。
func (r *acctRepo) ListActiveByUsername(username string) ([]models.RadiusAcctSession, error) {
	var sessions []models.RadiusAcctSession
	err := r.db.Where("username = ?", username).
		Order("acct_start_time ASC").Find(&sessions).Error
	return sessions, err
}

func (r *acctRepo) ArchiveSession(s *models.RadiusAcctSession, stopTime time.Time) error {
	return r.StopSession(s.NasIdentifier, s.AcctSessionID,
		s.AcctSessionTime, s.AcctInputOctets, s.AcctOutputOctets,
		stopTime, 999)
}
