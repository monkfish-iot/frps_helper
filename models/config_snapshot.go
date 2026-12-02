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
)

// 快照来源
const (
	SnapshotSourceFirstOnline = "first_online"
	SnapshotSourceManual      = "manual"
	SnapshotSourcePreRestore  = "pre_restore"
	SnapshotSourceScheduled   = "scheduled"
)

// 快照状态
const (
	SnapshotStatusCaptured = "captured"
	SnapshotStatusRestored = "restored"
	SnapshotStatusFailed   = "failed"
)

// 关键项状态
const (
	ConfigItemStatusOK      = "ok"
	ConfigItemStatusDrift   = "drift"
	ConfigItemStatusMissing = "missing"
	ConfigItemStatusNA      = "na"
	ConfigItemStatusError   = "error"
)

// DeviceConfigSnapshot 设备 UCI 全量快照（只读存档，永不自动下发）。
// Content 为掩码后的快照 JSON（{"meta":{...},"packages":{pkg:values}}），密钥 option 已替换为 "******"。
type DeviceConfigSnapshot struct {
	ID           uint      `json:"id" gorm:"column:id;primaryKey;autoIncrement"`
	TenantOrgID  string    `json:"tenant_org_id" gorm:"column:tenant_org_id;not null;size:64;index:idx_dcs_tenant_device_time,priority:1"`
	DeviceID     string    `json:"device_id" gorm:"column:device_id;not null;size:64;index:idx_dcs_tenant_device_time,priority:2;index:idx_dcs_device_sha,priority:1"`
	SnapshotID   string    `json:"snapshot_id" gorm:"column:snapshot_id;not null;size:64;uniqueIndex:idx_dcs_snapshot_id"`
	Content      string    `json:"content" gorm:"column:content;type:text"`
	SHA256       string    `json:"sha256" gorm:"column:sha256;size:64;index:idx_dcs_device_sha,priority:2"`
	Size         int       `json:"size" gorm:"column:size;default:0"`
	PackageCount int       `json:"package_count" gorm:"column:package_count;default:0"`
	Firmware     string    `json:"firmware" gorm:"column:firmware;size:64"`
	Model        string    `json:"model" gorm:"column:model;size:32"`
	Source       string    `json:"source" gorm:"column:source;size:16"`
	Status       string    `json:"status" gorm:"column:status;size:16;default:captured"`
	CapturedAt   time.Time `json:"captured_at" gorm:"column:captured_at;index:idx_dcs_tenant_device_time,priority:3"`
	CreatedAt    time.Time `json:"created_at" gorm:"column:created_at;autoCreateTime"`
}

func (DeviceConfigSnapshot) TableName() string {
	return "device_config_snapshots"
}

// DeviceConfigItem 关键项状态（每台设备每个关键项一行，随检查刷新）。
// 关键项定义表内置在 MonkFish-UI Go 代码中，不落库；此处仅保存设备当前值与比较结果。
type DeviceConfigItem struct {
	ID            uint       `json:"id" gorm:"column:id;primaryKey;autoIncrement"`
	TenantOrgID   string     `json:"tenant_org_id" gorm:"column:tenant_org_id;not null;size:64"`
	DeviceID      string     `json:"device_id" gorm:"column:device_id;not null;size:64;uniqueIndex:idx_dci_device_item,priority:1"`
	ItemKey       string     `json:"item_key" gorm:"column:item_key;not null;size:128;uniqueIndex:idx_dci_device_item,priority:2"`
	Value         string     `json:"value" gorm:"column:value;type:text"`
	ExpectedValue string     `json:"expected_value" gorm:"column:expected_value;type:text"`
	Status        string     `json:"status" gorm:"column:status;size:16"`
	CheckedAt     *time.Time `json:"checked_at" gorm:"column:checked_at"`
	RepairedAt    *time.Time `json:"repaired_at" gorm:"column:repaired_at"`
	LastError     string     `json:"last_error" gorm:"column:last_error;size:256"`
	CreatedAt     time.Time  `json:"created_at" gorm:"column:created_at;autoCreateTime"`
	UpdatedAt     time.Time  `json:"updated_at" gorm:"column:updated_at;autoUpdateTime"`
}

func (DeviceConfigItem) TableName() string {
	return "device_config_items"
}

// DeviceConfigPolicy 设备配置管理策略（不存在时按默认值处理）。
type DeviceConfigPolicy struct {
	ID              uint      `json:"id" gorm:"column:id;primaryKey;autoIncrement"`
	TenantOrgID     string    `json:"tenant_org_id" gorm:"column:tenant_org_id;not null;size:64"`
	DeviceID        string    `json:"device_id" gorm:"column:device_id;not null;size:64;uniqueIndex:idx_dcp_device_id"`
	SnapshotEnabled int       `json:"snapshot_enabled" gorm:"column:snapshot_enabled;default:1"`
	CheckEnabled    int       `json:"check_enabled" gorm:"column:check_enabled;default:1"`
	AutoRepair      int       `json:"auto_repair" gorm:"column:auto_repair;default:0"`
	CheckInterval   int       `json:"check_interval" gorm:"column:check_interval;default:3600"`
	RetainSnapshots int       `json:"retain_snapshots" gorm:"column:retain_snapshots;default:10"`
	CreatedAt       time.Time `json:"created_at" gorm:"column:created_at;autoCreateTime"`
	UpdatedAt       time.Time `json:"updated_at" gorm:"column:updated_at;autoUpdateTime"`
}

func (DeviceConfigPolicy) TableName() string {
	return "device_config_policies"
}
