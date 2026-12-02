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

package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
)

// 设备生命周期指标：join / status / auth 打点自 frpc/device_handler.go，
// online / total 在 /metrics 刷新时由 frpc.Server.RefreshMetrics 设置。
var (
	// DeviceJoinTotal 设备 join 请求数。result=accept/reject/error
	DeviceJoinTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "monkfish_frps_helper_device_join_total",
			Help: "Device join requests by result (accept/reject/error)",
		},
		[]string{"result"},
	)
	// DeviceJoinDuration join 处理耗时（含双向认证验签、CA 解密、DB 读写）
	DeviceJoinDuration = prometheus.NewHistogram(
		prometheus.HistogramOpts{
			Name:    "monkfish_frps_helper_device_join_duration_seconds",
			Help:    "Device join handling duration",
			Buckets: []float64{0.01, 0.05, 0.1, 0.5, 1.0, 5.0},
		},
	)
	// DeviceStatusTotal 设备 status 心跳请求累计数
	DeviceStatusTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "monkfish_frps_helper_device_status_total",
			Help: "Device status heartbeat requests",
		},
	)
	// DeviceAuthTotal 设备向 frps_helper 发起的认证请求数。result=success/fail
	DeviceAuthTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "monkfish_frps_helper_device_auth_total",
			Help: "Device auth requests by result (success/fail)",
		},
		[]string{"result"},
	)
	// DeviceOnline 当前在线设备数（内存会话计数，刷新时更新）
	DeviceOnline = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "monkfish_frps_helper_device_online",
			Help: "Currently online devices (in-memory sessions)",
		},
	)
	// DeviceTotal 注册设备总数（按状态分组）。status=online/offline/pending
	DeviceTotal = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "monkfish_frps_helper_device_registered",
			Help: "Registered devices by status",
		},
		[]string{"status"},
	)
	// Info 静态服务信息，恒为 1。version=进程版本，started_at=启动时间戳
	Info = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "monkfish_frps_helper_info",
			Help: "Static service info (always 1)",
		},
		[]string{"version", "started_at"},
	)
)

func init() {
	Registry.MustRegister(
		DeviceJoinTotal,
		DeviceJoinDuration,
		DeviceStatusTotal,
		DeviceAuthTotal,
		DeviceOnline,
		DeviceTotal,
		Info,
	)
}
