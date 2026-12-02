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

// DeviceReportEvent 设备在线上报队列（持久化，上报服务不可达时重试）。
//
// event_type: device_update / device_stop（class=1 无 start）。
type DeviceReportEvent struct {
	ID          int64     `gorm:"column:id;primaryKey;autoIncrement" json:"-"`
	EventType   string    `gorm:"column:event_type;size:32;not null" json:"-"`
	Payload     string    `gorm:"column:payload;type:text;not null" json:"-"`
	Attempts    int       `gorm:"column:attempts;not null;default:0" json:"-"`
	NextRetryAt time.Time `gorm:"column:next_retry_at;index;not null" json:"-"`
	CreatedAt   time.Time `gorm:"column:created_at;autoCreateTime" json:"-"`
}

func (DeviceReportEvent) TableName() string { return "device_report_queue" }

// 上报事件类型常量。
const (
	ReportEventUpdate = "device_update"
	ReportEventStop   = "device_stop"
)
