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

import (
	"time"

	"gorm.io/gorm"
)

// LocalUser 本地 RADIUS 用户（auth_source=local 时的认证数据源）。
//
// 与 Device 表完全独立：Device.user_name/password 是设备接入平台的凭证（南向设备认证入口），
// LocalUser 是由管理员在「认证源管理 → 本地用户」TAB 中创建的 RADIUS 用户，
// 用于独立用户身份的 WPA/Portal 认证。两者互不干扰。
//
// 密码字段存 CA 公钥加密的密文，由 frps_helper/pkg/ca Encrypt 生成、Decrypt 校验。
type LocalUser struct {
	ID uint `gorm:"primaryKey" json:"id"`

	// 用户名，RADIUS Access-Request 的 User-Name 匹配；唯一
	Username string `gorm:"column:username;size:128;uniqueIndex:idx_local_users_username,where:deleted_at IS NULL" json:"username"`

	// 密码（CA 公钥加密，json:"-" 不回传）
	Password string `gorm:"column:password;size:512" json:"-"`

	// 显示名（可选，仅展示用）
	DisplayName string `gorm:"column:display_name;size:128" json:"display_name"`

	// 状态：active=正常 / disabled=禁用（禁用用户一律 Access-Reject）
	Status string `gorm:"column:status;size:16;not null;default:active" json:"status"`

	// 备注（可选）
	Remark string `gorm:"column:remark;size:255" json:"remark"`

	// 网络策略（认证成功时随 Access-Accept 下发，由设备 webauthd 强制执行；0 = 不限）
	// 下行速率（Mbps），对应 VSA 10086 子属性 10（webauthd 的 in_rate，作用于 ip daddr）
	DownRateMbps uint32 `gorm:"column:down_rate_mbps;not null;default:0" json:"down_rate_mbps"`
	// 上行速率（Mbps），对应 VSA 10086 子属性 11（webauthd 的 out_rate，作用于 ip saddr）
	UpRateMbps uint32 `gorm:"column:up_rate_mbps;not null;default:0" json:"up_rate_mbps"`
	// 单次会话流量配额（MB），对应 VSA 10086 子属性 30 + 31
	DataQuotaMB uint32 `gorm:"column:data_quota_mb;not null;default:0" json:"data_quota_mb"`
	// 单次会话最长在线时长（秒），对应标准属性 27 Session-Timeout
	SessionTimeoutSec uint32 `gorm:"column:session_timeout_sec;not null;default:0" json:"session_timeout_sec"`
	// 空闲超时（秒），对应标准属性 28 Idle-Timeout（仅设备未配置 idle_timeout 时生效）
	IdleTimeoutSec uint32 `gorm:"column:idle_timeout_sec;not null;default:0" json:"idle_timeout_sec"`

	// 最后登录时间与来源 IP（登录成功时由 radius 包登录日志更新）
	LastLoginAt *time.Time `gorm:"column:last_login_at" json:"last_login_at,omitempty"`
	LastLoginIP string     `gorm:"column:last_login_ip;size:64" json:"last_login_ip"`

	CreatedAt time.Time      `gorm:"column:created_at" json:"created_at"`
	UpdatedAt time.Time      `gorm:"column:updated_at" json:"updated_at"`
	DeletedAt gorm.DeletedAt `gorm:"column:deleted_at" json:"-"`
}

// TableName 显式指定表名（默认 local_users）
func (LocalUser) TableName() string { return "local_users" }

// LocalUserLoginLog 本地 RADIUS 用户登录日志。
//
// 每一次 auth_source=local 且用户通过 LocalUser 表认证时写一条（成功与失败均记录）。
// 用于管理端查看用户登录历史（需求 7）。
type LocalUserLoginLog struct {
	ID uint `gorm:"primaryKey" json:"id"`

	Username  string    `gorm:"column:username;size:128;index:idx_ulog_user" json:"username"`
	Success   bool      `gorm:"column:success;not null" json:"success"`
	SourceIP  string    `gorm:"column:source_ip;size:64" json:"source_ip"`
	NASIP     string    `gorm:"column:nas_ip;size:64" json:"nas_ip"`
	NASID     string    `gorm:"column:nas_id;size:128" json:"nas_id"`
	Msg       string    `gorm:"column:msg;size:255" json:"msg"`
	CreatedAt time.Time `gorm:"column:created_at;index:idx_ulog_created" json:"created_at"`
}

func (LocalUserLoginLog) TableName() string { return "local_user_login_logs" }
