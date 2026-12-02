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

// FRPS 第三方认证指标：打点自 frpc/auth_handler.go（/handler 的 Login/Ping）
// 与 frpc/server.go 的 listClientsHandler（/clients）。
var (
	// FrpsAuthRequestsTotal FRPS 第三方认证请求数。
	// op=Login/Ping/unknown；result=accept/reject/error/unknown_op
	FrpsAuthRequestsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "monkfish_frps_helper_frps_auth_requests_total",
			Help: "FRPS third-party auth requests by op and result",
		},
		[]string{"op", "result"},
	)
	// FrpsAuthDuration FRPS 第三方认证处理耗时（按 op 分组）
	FrpsAuthDuration = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "monkfish_frps_helper_frps_auth_duration_seconds",
			Help:    "FRPS third-party auth handling duration",
			Buckets: []float64{0.005, 0.01, 0.05, 0.1, 0.5, 1.0},
		},
		[]string{"op"},
	)
	// FrpsClientListRequestsTotal /clients 接口请求数。result=ok/error
	FrpsClientListRequestsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "monkfish_frps_helper_frps_client_list_requests_total",
			Help: "FRPS /clients endpoint requests by result",
		},
		[]string{"result"},
	)
)

func init() {
	Registry.MustRegister(
		FrpsAuthRequestsTotal,
		FrpsAuthDuration,
		FrpsClientListRequestsTotal,
	)
}
