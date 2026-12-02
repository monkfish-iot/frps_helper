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
)

// WADeviceState wifiagent 设备接入状态（按 device_id 一行）。
type WADeviceState struct {
	DeviceID    string    `json:"device_id" gorm:"column:device_id;primaryKey;size:64"`
	TenantOrgID string    `json:"tenant_org_id" gorm:"column:tenant_org_id;size:64"`
	BootID      string    `json:"boot_id" gorm:"column:boot_id;size:64"`
	LastSeq     uint64    `json:"last_seq" gorm:"column:last_seq;default:0"`
	LastBatchID string    `json:"last_batch_id" gorm:"column:last_batch_id;size:160"`
	HealthColor string    `json:"health_color" gorm:"column:health_color;size:8;default:green"` // green/yellow/red（告警引擎派生）
	LastSeen    time.Time `json:"last_seen" gorm:"column:last_seen"`
	UpdatedAt   time.Time `json:"updated_at" gorm:"column:updated_at;autoUpdateTime"`
}

func (WADeviceState) TableName() string { return "wa_device_state" }

// WABatch 一批上行（kpi/low/event），batch_id 唯一保证幂等。
type WABatch struct {
	ID          uint64         `json:"id" gorm:"column:id;primaryKey;autoIncrement"`
	BatchID     string         `json:"batch_id" gorm:"column:batch_id;size:160;uniqueIndex:idx_wa_batch_id"`
	DeviceID    string         `json:"device_id" gorm:"column:device_id;size:64;index:idx_wa_batch_dev,priority:1"`
	TenantOrgID string         `json:"tenant_org_id" gorm:"column:tenant_org_id;size:64"`
	BootID      string         `json:"boot_id" gorm:"column:boot_id;size:64;index:idx_wa_batch_dev,priority:2"`
	BatchType   string         `json:"batch_type" gorm:"column:batch_type;size:16"`
	SeqFrom     uint64         `json:"seq_from" gorm:"column:seq_from"`
	SeqTo       uint64         `json:"seq_to" gorm:"column:seq_to"`
	Digest      string         `json:"digest" gorm:"column:digest;size:64"`
	Payload     datatypes.JSON `json:"payload,omitempty" gorm:"column:payload"`
	Size        int            `json:"size" gorm:"column:size"`
	TSDevice    int64          `json:"ts_device" gorm:"column:ts_device"`
	TSQuality   string         `json:"ts_quality" gorm:"column:ts_quality;size:16"`
	ReceivedAt  time.Time      `json:"received_at" gorm:"column:received_at;autoCreateTime"`
}

func (WABatch) TableName() string { return "wa_batches" }

// WAEvent 事件明细（仅 type=event 的批次拆行）。
type WAEvent struct {
	ID         uint64         `json:"id" gorm:"column:id;primaryKey;autoIncrement"`
	DeviceID   string         `json:"device_id" gorm:"column:device_id;size:64;uniqueIndex:idx_wa_event_dev_seq,priority:1"`
	BootID     string         `json:"boot_id" gorm:"column:boot_id;size:64;uniqueIndex:idx_wa_event_dev_seq,priority:2"`
	Seq        uint64         `json:"seq" gorm:"column:seq;uniqueIndex:idx_wa_event_dev_seq,priority:3"`
	Key        string         `json:"key" gorm:"column:event_key;size:128"`
	Critical   bool           `json:"critical" gorm:"column:critical"`
	Payload    datatypes.JSON `json:"payload" gorm:"column:payload"`
	TSDevice   int64          `json:"ts_device" gorm:"column:ts_device"`
	ReceivedAt time.Time      `json:"received_at" gorm:"column:received_at;autoCreateTime"`
}

func (WAEvent) TableName() string { return "wa_events" }

// WAGap 序号缺口（服务端观测；设备当前只能 resync）。
type WAGap struct {
	ID         uint64     `json:"id" gorm:"column:id;primaryKey;autoIncrement"`
	DeviceID   string     `json:"device_id" gorm:"column:device_id;size:64;index:idx_wa_gap_dev,priority:1"`
	BootID     string     `json:"boot_id" gorm:"column:boot_id;size:64;index:idx_wa_gap_dev,priority:2"`
	FromSeq    uint64     `json:"from_seq" gorm:"column:from_seq"`
	ToSeq      uint64     `json:"to_seq" gorm:"column:to_seq"`
	DetectedAt time.Time  `json:"detected_at" gorm:"column:detected_at"`
	ResolvedAt *time.Time `json:"resolved_at" gorm:"column:resolved_at"`
}

func (WAGap) TableName() string { return "wa_gaps" }

// WAConfig wifiagent 配置版本（device_id 为空表示租户级默认）。
type WAConfig struct {
	ID          uint64         `json:"id" gorm:"column:id;primaryKey;autoIncrement"`
	TenantOrgID string         `json:"tenant_org_id" gorm:"column:tenant_org_id;size:64;uniqueIndex:idx_wa_config_ver,priority:1"`
	DeviceID    string         `json:"device_id" gorm:"column:device_id;size:64;uniqueIndex:idx_wa_config_ver,priority:2"`
	Version     string         `json:"version" gorm:"column:version;size:64;uniqueIndex:idx_wa_config_ver,priority:3"`
	Content     datatypes.JSON `json:"content" gorm:"column:content"`
	Active      bool           `json:"active" gorm:"column:active;index:idx_wa_config_active"`
	PublishedBy string         `json:"published_by" gorm:"column:published_by;size:128"`
	PublishedAt time.Time      `json:"published_at" gorm:"column:published_at;autoCreateTime"`
}

func (WAConfig) TableName() string { return "wa_configs" }

// WACommand on-demand 命令（scan/probe；action 仅审计拒绝）。
type WACommand struct {
	ID          uint64         `json:"id" gorm:"column:id;primaryKey;autoIncrement"`
	DeviceID    string         `json:"device_id" gorm:"column:device_id;size:64;index:idx_wa_command_dev,priority:1"`
	TenantOrgID string         `json:"tenant_org_id" gorm:"column:tenant_org_id;size:64"`
	Kind        string         `json:"kind" gorm:"column:kind;size:16"`
	Params      datatypes.JSON `json:"params" gorm:"column:params"`
	State       string         `json:"state" gorm:"column:state;size:16;index:idx_wa_command_dev,priority:2"`
	Result      datatypes.JSON `json:"result,omitempty" gorm:"column:result"`
	IssuedBy    string         `json:"issued_by" gorm:"column:issued_by;size:128"`
	CreatedAt   time.Time      `json:"created_at" gorm:"column:created_at;autoCreateTime"`
	SentAt      *time.Time     `json:"sent_at" gorm:"column:sent_at"`
	FinishedAt  *time.Time     `json:"finished_at" gorm:"column:finished_at"`
	ExpiresAt   time.Time      `json:"expires_at" gorm:"column:expires_at"`
}

func (WACommand) TableName() string { return "wa_commands" }
