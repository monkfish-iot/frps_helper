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

// RADIUS 记账会话表模型（纯会话记录，不含租户/账号/计费列）。
// 主键为应用层生成的 UUIDv7，不使用自增 ID。

// RadiusAcctSession RADIUS 当前会话表（radacct 作用）：Start 创建、Interim 更新，
// Stop/超时归档到 history 后删除。acct_* 列存 NAS 最新上报累计值。
type RadiusAcctSession struct {
	ID               string    `gorm:"column:id;primaryKey;size:36"` // UUIDv7
	NasIdentifier    string    `gorm:"column:nas_identifier;not null;size:64;uniqueIndex:uq_ras_nas_session,priority:1"`
	AcctSessionID    string    `gorm:"column:acct_session_id;not null;size:128;uniqueIndex:uq_ras_nas_session,priority:2"`
	Username         string    `gorm:"column:username;not null;size:255"`
	CallingStationID string    `gorm:"column:calling_station_id;size:64"`
	CalledStationID  string    `gorm:"column:called_station_id;size:64"`
	FramedIPAddress  string    `gorm:"column:framed_ip_address;size:64"`
	AcctSessionTime  int64     `gorm:"column:acct_session_time;not null;default:0"`  // 累计时长（秒）
	AcctInputOctets  int64     `gorm:"column:acct_input_octets;not null;default:0"`  // 累计上行（字节）
	AcctOutputOctets int64     `gorm:"column:acct_output_octets;not null;default:0"` // 累计下行（字节）
	AcctStartTime    time.Time `gorm:"column:acct_start_time;not null"`
	AcctUpdateTime   time.Time `gorm:"column:acct_update_time;not null;index"`
	CreatedAt        time.Time `gorm:"column:created_at"`
	UpdatedAt        time.Time `gorm:"column:updated_at"`
}

func (RadiusAcctSession) TableName() string { return "radius_acct_session" }

// RadiusAcctSessionHistory 归档历史表：Stop 或超时归档时写入，保留终止原因。
type RadiusAcctSessionHistory struct {
	ID                 string    `gorm:"column:id;primaryKey;size:36"` // UUIDv7
	NasIdentifier      string    `gorm:"column:nas_identifier;not null;size:64"`
	AcctSessionID      string    `gorm:"column:acct_session_id;not null;size:128;index"`
	Username           string    `gorm:"column:username;not null;size:255;index"`
	CallingStationID   string    `gorm:"column:calling_station_id;size:64"`
	CalledStationID    string    `gorm:"column:called_station_id;size:64"`
	FramedIPAddress    string    `gorm:"column:framed_ip_address;size:64"`
	AcctSessionTime    int64     `gorm:"column:acct_session_time;not null;default:0"`
	AcctInputOctets    int64     `gorm:"column:acct_input_octets;not null;default:0"`
	AcctOutputOctets   int64     `gorm:"column:acct_output_octets;not null;default:0"`
	AcctStartTime      time.Time `gorm:"column:acct_start_time"`
	AcctUpdateTime     time.Time `gorm:"column:acct_update_time"`
	AcctStopTime       time.Time `gorm:"column:acct_stop_time;index"`
	AcctTerminateCause uint32    `gorm:"column:acct_terminate_cause;not null;default:0"`
	CreatedAt          time.Time `gorm:"column:created_at"`
}

func (RadiusAcctSessionHistory) TableName() string { return "radius_acct_session_history" }
