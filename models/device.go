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

	"gorm.io/datatypes"
	"gorm.io/gorm"
)

// Device 设备表模型，保留原始表结构。
// additional_data 字段移除了 type:jsonb tag 以兼容 SQLite（SQLite 中 JSON 存为 TEXT）。
type Device struct {
	ID               uint   `json:"id" gorm:"column:id;primaryKey;autoIncrement"`
	TenantOrgID      string `json:"tenant_org_id" gorm:"column:tenant_org_id;not null;size:64"`
	DeviceID         string `json:"device_id" gorm:"column:device_id;not null;size:64;uniqueIndex:idx_devices_device_id,where:deleted_at IS NULL"`
	ExtPort          int64  `json:"ext_port" gorm:"column:ext_port;default:0"`
	ExtIPAddress     string `json:"ext_ip_address" gorm:"column:ext_ip_address;size:64"`
	LanIP            string `json:"lan_ip" gorm:"column:lan_ip;size:64"` // local_if 的 IPv4（join/status 上报，每次刷新）
	SessionID        string `json:"session_id" gorm:"column:session_id;size:64;uniqueIndex:idx_devices_session_id,where:deleted_at IS NULL AND session_id != ''"`
	PortalUuid       string `json:"portal_uuid" gorm:"column:portal_uuid;size:64;uniqueIndex:idx_devices_portal_uuid,where:deleted_at IS NULL AND portal_uuid != ''"`
	DeviceName       string `json:"device_name" gorm:"column:device_name;size:128"`
	Model            string `json:"model" gorm:"column:model;size:32"`
	Version          string `json:"version" gorm:"column:version;size:64"`
	Vendor           string `json:"vendor" gorm:"column:vendor;size:32"`
	ACAddress        string `json:"ac_address" gorm:"column:ac_address;size:64"`
	MACAddress       string `json:"mac_address" gorm:"column:mac_address;size:17"`
	PubKey           string `json:"pub_key" gorm:"column:pub_key;size:512"`
	UMac             uint64 `json:"umac" gorm:"column:umac;default:0;uniqueIndex:idx_devices_umac,where:deleted_at IS NULL AND umac != 0"`
	Class            int    `json:"class" gorm:"column:class;default:0"`
	Status           string `json:"status" gorm:"column:status;default:offline;size:20"`
	// StatusReason 离线原因（如「固件升级」，由管理端强制置离线时写入）；设备重新上线时清空。
	StatusReason     string `json:"status_reason" gorm:"column:status_reason;size:64;default:''"`
	UserName         string `json:"user_name" gorm:"column:user_name;size:256"`
	Password         string `json:"-" gorm:"column:password;size:256"`         // 密码不回传，防泄露
	FrpcMode         string `json:"frpc_mode" gorm:"column:frpc_mode;size:16"` // frpc 开关：""=自动(IP对比)，on=强制开启，off=强制不执行
	AssignmentStatus string `json:"assignment_status" gorm:"column:assignment_status;default:unassigned;size:20"`
	// Group 设备分组名（运维自定义，如 "门店-001"），空串表示未分组。
	Group string `json:"group" gorm:"column:group_name;size:64;default:''"`
	// Tags 设备标签，逗号分隔字符串（如 "wifi,branch"），便于检索。
	Tags string `json:"tags" gorm:"column:tags;size:256;default:''"`

	// 每设备 RADIUS 对接参数（首次 join 时按全局宣告配置落库，空值才补充；
	// auth/acct secret 每设备独立生成，可经北向接口编辑，重 join 不覆盖）。
	RadAuthServer string `json:"rad_auth_server" gorm:"column:rad_auth_server;size:64"`
	RadAcctServer string `json:"rad_acct_server" gorm:"column:rad_acct_server;size:64"`
	RadNasIP      string `json:"rad_nas_ip" gorm:"column:rad_nas_ip;size:64"`
	RadAuthSecret string `json:"-" gorm:"column:rad_auth_secret;size:64"`
	RadAcctSecret string `json:"-" gorm:"column:rad_acct_secret;size:64"`
	RadAuthPort   int    `json:"rad_auth_port" gorm:"column:rad_auth_port;default:0"`
	RadAcctPort   int    `json:"rad_acct_port" gorm:"column:rad_acct_port;default:0"`

	AdditionalData datatypes.JSON `json:"additional_data" gorm:"column:additional_data"`
	LastHeartbeat  *time.Time     `json:"last_heartbeat" gorm:"column:last_heartbeat"`
	OnlineSince    *time.Time     `json:"online_since" gorm:"column:online_since"`
	FirstSeen      time.Time      `json:"first_seen" gorm:"column:first_seen;autoCreateTime"`
	CreatedAt      time.Time      `json:"created_at" gorm:"column:created_at;autoCreateTime"`
	UpdatedAt      time.Time      `json:"updated_at" gorm:"column:updated_at;autoUpdateTime"`
	DeletedAt      gorm.DeletedAt `json:"deleted_at" gorm:"column:deleted_at;index"`
}

func (Device) TableName() string {
	return "devices"
}
