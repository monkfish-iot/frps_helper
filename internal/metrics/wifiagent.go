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

// wifiagent 接入面指标。
var (
	// WAIngestTotal 批次处理计数（type=kpi/low/event/unknown；result=ok/duplicate/conflict/bad_request/error）。
	WAIngestTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "monkfish_frps_helper_wifiagent_ingest_total",
			Help: "wifiagent ingest batches by type and result",
		},
		[]string{"type", "result"},
	)
	// WAAuthFailTotal 鉴权失败计数（reason=header/timestamp/signature/device/pubkey/replay/unknown）。
	WAAuthFailTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "monkfish_frps_helper_wifiagent_auth_fail_total",
			Help: "wifiagent authentication failures by reason",
		},
		[]string{"reason"},
	)
	// WABatchBytes 批次大小分布。
	WABatchBytes = prometheus.NewHistogram(
		prometheus.HistogramOpts{
			Name:    "monkfish_frps_helper_wifiagent_batch_bytes",
			Help:    "wifiagent batch body size in bytes",
			Buckets: prometheus.ExponentialBuckets(512, 2, 7),
		},
	)
	// WAIngestDuration 落库耗时。
	WAIngestDuration = prometheus.NewHistogram(
		prometheus.HistogramOpts{
			Name:    "monkfish_frps_helper_wifiagent_ingest_duration_seconds",
			Help:    "wifiagent ingest processing duration",
			Buckets: prometheus.DefBuckets,
		},
	)
	// WASeqGapTotal 序号缺口计数。
	WASeqGapTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "monkfish_frps_helper_wifiagent_seq_gap_total",
			Help: "wifiagent detected sequence gaps",
		},
	)
	// WACommandTotal 命令计数（kind=scan/probe/action；state=pending/rejected/done/failed）。
	WACommandTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "monkfish_frps_helper_wifiagent_command_total",
			Help: "wifiagent on-demand commands by kind and state",
		},
		[]string{"kind", "state"},
	)
	// WAAlertsFiredTotal 告警触发计数（severity=warning/critical/info）。
	WAAlertsFiredTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "monkfish_frps_helper_wifiagent_alert_fired_total",
			Help: "wifiagent telemetry alerts fired by severity",
		},
		[]string{"severity"},
	)
	// WANotifyTotal 告警通知计数（channel=inbox/webhook；result=ok/failed）。
	WANotifyTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "monkfish_frps_helper_wifiagent_alert_notify_total",
			Help: "wifiagent alert notifications by channel and result",
		},
		[]string{"channel", "result"},
	)
)

func init() {
	Registry.MustRegister(
		WAIngestTotal,
		WAAuthFailTotal,
		WABatchBytes,
		WAIngestDuration,
		WASeqGapTotal,
		WACommandTotal,
		WAAlertsFiredTotal,
		WANotifyTotal,
	)
}
