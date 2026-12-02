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

// FRPS dashboard 聚合指标：frpc.Server.RefreshMetrics 通过 dashboard API
// （probeFrps）在 /metrics 抓取时 lazy 刷新。
var (
	// FrpsReachable FRPS dashboard 是否可达（1=可达，0=不可达）
	FrpsReachable = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "monkfish_frps_helper_frps_reachable",
			Help: "FRPS dashboard reachability (1=up, 0=down)",
		},
	)
	// FrpsVersionInfo FRPS 版本号信息，恒为 1。version=FRPS 版本
	FrpsVersionInfo = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "monkfish_frps_helper_frps_version_info",
			Help: "FRPS version info (always 1)",
		},
		[]string{"version"},
	)
	// FrpsClientsOnline FRPS 在线客户端数（/api/clients online=true 计数）
	FrpsClientsOnline = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "monkfish_frps_helper_frps_clients_online",
			Help: "FRPS online clients",
		},
	)
	// FrpsClientsTotal FRPS 注册客户端总数（含离线，/api/serverinfo clientCounts）
	FrpsClientsTotal = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "monkfish_frps_helper_frps_clients_registered",
			Help: "FRPS registered clients (including offline)",
		},
	)
	// FrpsConnsCurrent FRPS 当前活跃连接数
	FrpsConnsCurrent = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "monkfish_frps_helper_frps_conns_current",
			Help: "FRPS current connections",
		},
	)
	// FrpsTrafficInBytes FRPS 累计入口流量（serverinfo totalTrafficIn）
	FrpsTrafficInBytes = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "monkfish_frps_helper_frps_traffic_in_bytes",
			Help: "FRPS total traffic in bytes",
		},
	)
	// FrpsTrafficOutBytes FRPS 累计出口流量（serverinfo totalTrafficOut）
	FrpsTrafficOutBytes = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "monkfish_frps_helper_frps_traffic_out_bytes",
			Help: "FRPS total traffic out bytes",
		},
	)
)

func init() {
	Registry.MustRegister(
		FrpsReachable,
		FrpsVersionInfo,
		FrpsClientsOnline,
		FrpsClientsTotal,
		FrpsConnsCurrent,
		FrpsTrafficInBytes,
		FrpsTrafficOutBytes,
	)
}
