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

import "github.com/prometheus/client_golang/prometheus"

// 设备在线上报（class=1）指标。
var (
	// DeviceReportEnqueued 入队事件数。event=update/stop
	DeviceReportEnqueued = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "monkfish_frps_helper_device_report_enqueued_total",
			Help: "Device online reports enqueued by event",
		},
		[]string{"event"},
	)
	// DeviceReportBatchTotal 批量发送结果。result=ok/fail
	DeviceReportBatchTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "monkfish_frps_helper_device_report_batch_total",
			Help: "Device online report batch send results",
		},
		[]string{"result"},
	)
	// DeviceReportDroppedTotal 超过最大重试次数被丢弃的事件数
	DeviceReportDroppedTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "monkfish_frps_helper_device_report_dropped_total",
			Help: "Device online reports dropped after max attempts",
		},
	)
)

func init() {
	Registry.MustRegister(
		DeviceReportEnqueued,
		DeviceReportBatchTotal,
		DeviceReportDroppedTotal,
	)
}
