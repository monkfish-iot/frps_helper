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

package models

import "time"

// DevicePubkey 设备公钥钉扎库（双向认证/方案 D 公钥钉扎）：
// 首次 join 时将设备 RSA-2048 SPKI 公钥入库，后续 status/auth 验签凭此公钥；
// 同一 device_id 出现不同公钥视为抢注/换钥，默认拒绝（errPubkeyConflict）。
type DevicePubkey struct {
	DeviceID     string     `json:"device_id" gorm:"column:device_id;primaryKey;size:32"` // 22 字符 BASE62（或 MAC 兜底）
	PubkeyPEM    string     `json:"pubkey_pem" gorm:"column:pubkey_pem;not null"`         // RSA-2048 SPKI PEM
	RegisteredAt time.Time  `json:"registered_at" gorm:"column:registered_at;autoCreateTime"`
	LastSeenAt   *time.Time `json:"last_seen_at" gorm:"column:last_seen_at"`
	Status       int        `json:"status" gorm:"column:status;default:1"` // 1=正常, 0=禁用
}

func (DevicePubkey) TableName() string {
	return "device_pubkey"
}
