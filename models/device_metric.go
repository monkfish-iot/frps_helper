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

// DeviceMetric 设备历史指标采样点。
// resolution 为采样粒度（秒）：60=原始上报，300=5 分钟聚合，3600=1 小时聚合。
// 内存/磁盘容量沿用设备上报单位 KB；net_*_bytes 为累计字节数（查询时差分成速率）。
type DeviceMetric struct {
	ID         uint64  `json:"id" gorm:"column:id;primaryKey;autoIncrement"`
	DeviceID   string  `json:"device_id" gorm:"column:device_id;size:64;not null;uniqueIndex:idx_device_metrics_point,priority:1;index:idx_device_metrics_query,priority:1"`
	Resolution int     `json:"resolution" gorm:"column:resolution;not null;uniqueIndex:idx_device_metrics_point,priority:2;index:idx_device_metrics_query,priority:2"`
	TS         int64   `json:"ts" gorm:"column:ts;not null;uniqueIndex:idx_device_metrics_point,priority:3;index:idx_device_metrics_query,priority:3"`
	CPUTemp    float64 `json:"cpu_temp" gorm:"column:cpu_temp;not null;default:0"`
	MemTotal   uint64  `json:"mem_total" gorm:"column:mem_total;not null;default:0"`
	MemFree    uint64  `json:"mem_free" gorm:"column:mem_free;not null;default:0"`
	DiskTotal  uint64  `json:"disk_total" gorm:"column:disk_total;not null;default:0"`
	DiskFree   uint64  `json:"disk_free" gorm:"column:disk_free;not null;default:0"`
	NetRxBytes uint64  `json:"net_rx_bytes" gorm:"column:net_rx_bytes;not null;default:0"`
	NetTxBytes uint64  `json:"net_tx_bytes" gorm:"column:net_tx_bytes;not null;default:0"`
	Online     int     `json:"online" gorm:"column:online;not null;default:0"`
}

func (DeviceMetric) TableName() string {
	return "device_metrics"
}
