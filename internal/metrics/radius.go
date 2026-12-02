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

// RADIUS 认证/记账指标：打点自 radius/auth_server.go 与 radius/acct_server.go。
// source/device/local/radius/ldap/http；stage=start/interim/stop。
var (
	// RadiusAuthRequestsTotal RADIUS Access-Request 计数。
	// source=认证源类型；result=accept/reject/error（error 含上游不可达未回包）
	RadiusAuthRequestsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "monkfish_frps_helper_radius_auth_requests_total",
			Help: "RADIUS Access-Request count by source and result",
		},
		[]string{"source", "result"},
	)
	// RadiusAuthDuration RADIUS 认证耗时（含上游代理转发）
	RadiusAuthDuration = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "monkfish_frps_helper_radius_auth_duration_seconds",
			Help:    "RADIUS auth handling duration by source",
			Buckets: []float64{0.005, 0.01, 0.05, 0.1, 0.5, 1.0, 5.0},
		},
		[]string{"source"},
	)
	// RadiusAcctRequestsTotal RADIUS Accounting-Request 计数。
	// stage=start/interim/stop/unknown；result=ok/error
	RadiusAcctRequestsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "monkfish_frps_helper_radius_acct_requests_total",
			Help: "RADIUS Accounting-Request count by stage and result",
		},
		[]string{"stage", "result"},
	)
	// RadiusAcctDuration RADIUS 记账请求耗时
	RadiusAcctDuration = prometheus.NewHistogram(
		prometheus.HistogramOpts{
			Name:    "monkfish_frps_helper_radius_acct_duration_seconds",
			Help:    "RADIUS accounting handling duration",
			Buckets: []float64{0.005, 0.01, 0.05, 0.1, 0.5, 1.0, 5.0},
		},
	)
	// RadiusAcctSessionsCompletedTotal 累计完成的会话数（收到有效 Stop 并落库）
	RadiusAcctSessionsCompletedTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "monkfish_frps_helper_radius_acct_sessions_completed_total",
			Help: "Completed RADIUS accounting sessions (Stop archived)",
		},
	)
	// RadiusAcctOnlineSessions 当前在线的 Portal 会话数（当前会话表行数，刷新时更新）
	RadiusAcctOnlineSessions = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "monkfish_frps_helper_radius_acct_online_sessions",
			Help: "Currently online RADIUS accounting sessions",
		},
	)
)

func init() {
	Registry.MustRegister(
		RadiusAuthRequestsTotal,
		RadiusAuthDuration,
		RadiusAcctRequestsTotal,
		RadiusAcctDuration,
		RadiusAcctSessionsCompletedTotal,
		RadiusAcctOnlineSessions,
	)
}
