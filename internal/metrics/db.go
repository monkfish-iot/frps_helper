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

// 数据库连接池指标：/metrics 刷新时由 frpc.Server.RefreshMetrics
// 从 sqlDB.Stats() 读取并设置。
var (
	// DbOpenConnections 当前打开的连接数
	DbOpenConnections = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "monkfish_frps_helper_db_open_connections",
			Help: "Database open connections",
		},
	)
	// DbIdleConnections 空闲连接数
	DbIdleConnections = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "monkfish_frps_helper_db_idle_connections",
			Help: "Database idle connections",
		},
	)
	// DbInUseConnections 正在使用的连接数
	DbInUseConnections = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "monkfish_frps_helper_db_in_use_connections",
			Help: "Database in-use connections",
		},
	)
	// DbWaitCount 因连接池耗尽而等待的累计次数（database/sql WaitCount 为单调值，
	// 用 Gauge 承载；PromQL 中用 increase()/rate() 观察增量）
	DbWaitCount = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "monkfish_frps_helper_db_pool_waits",
			Help: "Cumulative connection pool waits (use increase()/rate() for delta)",
		},
	)
	// DbPingSuccess 数据库是否可达（1=up，0=down）
	DbPingSuccess = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "monkfish_frps_helper_db_ping_success",
			Help: "Database reachability (1=up, 0=down)",
		},
	)
)

func init() {
	Registry.MustRegister(
		DbOpenConnections,
		DbIdleConnections,
		DbInUseConnections,
		DbWaitCount,
		DbPingSuccess,
	)
}
