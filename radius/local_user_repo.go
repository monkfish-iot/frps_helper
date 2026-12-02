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
	"time"

	"gorm.io/gorm"

	"frps_helper/models"
)

// localUserRepo LocalUserRepository 的 GORM 实现（由 main.go 装配）。
type localUserRepo struct {
	db *gorm.DB
}

// NewLocalUserRepo 创建 LocalUserRepository
func NewLocalUserRepo(db *gorm.DB) LocalUserRepository {
	return &localUserRepo{db: db}
}

func (r *localUserRepo) GetByUsername(username string) (*models.LocalUser, bool, error) {
	var u models.LocalUser
	err := r.db.Where("username = ?", username).First(&u).Error
	if err == gorm.ErrRecordNotFound {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return &u, true, nil
}

func (r *localUserRepo) TouchLastLogin(id uint, ip string) error {
	now := time.Now()
	return r.db.Model(&models.LocalUser{}).Where("id = ?", id).Updates(map[string]interface{}{
		"last_login_at": &now,
		"last_login_ip": ip,
	}).Error
}

func (r *localUserRepo) AddLoginLog(log *models.LocalUserLoginLog) error {
	log.CreatedAt = time.Now()
	return r.db.Create(log).Error
}
