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

// Package metrics 提供frps_helper 的 Prometheus 指标采集层。
// 所有业务指标以 monkfish_ 前缀命名，注册到独立的 Registry，
// 由 manage server（7443）的 /metrics 端点暴露（默认仅 127.0.0.1 可访问）。
package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
)

// Registry frps_helper 专用指标注册表（不使用默认全局 Registry，避免混入无关指标）
var Registry = prometheus.NewRegistry()

func init() {
	// Go runtime 与进程级指标（goroutines / memstats / RSS / CPU / FD 等）
	Registry.MustRegister(collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	Registry.MustRegister(collectors.NewGoCollector())
}
