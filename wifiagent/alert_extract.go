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

package wifiagent

import (
	"encoding/json"
	"strings"
	"time"

	"frps_helper/models"
)

// builtinMetricRegistry 出厂指标注册表：批次指标 → 标准指标点。
// Derived=true 的复合指标走 deriveMetric 专用抽取；其余按 JSONPath 通用抽取。
func builtinMetricRegistry() []models.WAMetricRegistry {
	return []models.WAMetricRegistry{
		{MetricID: "E1_cpu_pct", SourceMetric: "E1", JSONPath: "cpu_usage_permille", Scale: 0.1, Unit: "%",
			Desc: "CPU 利用率", DefaultWarnOp: ">", DefaultWarnThreshold: 90, DefaultWarnCycles: 5,
			DefaultSeverity: "warning", DefaultCooldownSec: 1800},
		{MetricID: "E2_mem_avail_kb", SourceMetric: "E2", JSONPath: "mem_available_kb", Scale: 1, Unit: "KB",
			Desc: "可用内存绝对值（设备端不报总量，阈值按 KB 配置）", DefaultWarnOp: "<", DefaultWarnThreshold: 32768, DefaultWarnCycles: 5,
			DefaultSeverity: "warning", DefaultCooldownSec: 1800},
		{MetricID: "A9_soc_temp_c", SourceMetric: "A9", JSONPath: "temp_mc", Scale: 0.001, Unit: "°C",
			Desc: "SoC 温度", DefaultCritOp: ">", DefaultCritThreshold: 70, DefaultCritCycles: 10,
			DefaultSeverity: "critical", DefaultCooldownSec: 3600},
		{MetricID: "A9r_radio_temp_c", SourceMetric: "A9r", JSONPath: "temp_mc", Aggregate: "max", Scale: 0.001, Unit: "°C",
			Desc: "射频温度（多射频取最大）", DefaultCritOp: ">", DefaultCritThreshold: 65, DefaultCritCycles: 10,
			DefaultSeverity: "critical", DefaultCooldownSec: 3600},
		{MetricID: "F6_gateway_loss_pct", SourceMetric: "F6", JSONPath: "loss_permille", Scale: 0.1, Unit: "%",
			Desc: "网关 ping 丢包率", DefaultWarnOp: ">", DefaultWarnThreshold: 5, DefaultWarnCycles: 3,
			DefaultSeverity: "warning", DefaultCooldownSec: 1800},
		{MetricID: "F7_public_loss_pct", SourceMetric: "F7", JSONPath: "loss_permille", Scale: 0.1, Unit: "%",
			Desc: "公网 ping 丢包率", DefaultWarnOp: ">", DefaultWarnThreshold: 5, DefaultWarnCycles: 3,
			DefaultSeverity: "warning", DefaultCooldownSec: 1800},
		{MetricID: "F12_dns_ok", SourceMetric: "F12", Derived: true, Unit: "bool",
			Desc: "DNS 探测结果（1=成功）", DefaultWarnOp: "==", DefaultWarnThreshold: 0, DefaultWarnCycles: 3,
			DefaultSeverity: "warning", DefaultCooldownSec: 1800},
		{MetricID: "F13_conntrack_pct", SourceMetric: "F13", JSONPath: "usage_permille", Scale: 0.1, Unit: "%",
			Desc: "conntrack 使用率", DefaultWarnOp: ">", DefaultWarnThreshold: 80, DefaultWarnCycles: 5,
			DefaultCritOp: ">", DefaultCritThreshold: 90, DefaultCritCycles: 5,
			DefaultSeverity: "warning", DefaultCooldownSec: 1800},
		{MetricID: "B3_avg_signal_dbm", SourceMetric: "B3", Derived: true, Unit: "dBm",
			Desc: "关联终端平均信号（全部射频）", DefaultWarnOp: "<", DefaultWarnThreshold: -70, DefaultWarnCycles: 10,
			DefaultSeverity: "warning", DefaultCooldownSec: 3600},
		{MetricID: "F18_tunnel_established", SourceMetric: "F18", JSONPath: "established", Scale: 1, Unit: "bool",
			Desc: "隧道连接状态（1=已建立）", DefaultCritOp: "==", DefaultCritThreshold: 0, DefaultCritCycles: 3,
			DefaultSeverity: "critical", DefaultCooldownSec: 1800},
	}
}

// extractMetrics 从 KPI payload 抽取标准化指标点。
// payload 是 {"id":"E1","data":{...}} 数组；抽取失败或字段 null 时静默跳过（降级语义）。
func extractMetrics(payload json.RawMessage, tsDevice int64) []models.WAMetricPoint {
	if len(payload) == 0 {
		return nil
	}
	var items []struct {
		ID   string          `json:"id"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(payload, &items); err != nil {
		return nil
	}
	specs := metricSpecIndex()
	now := time.Now().Unix()
	ts := normalizeDeviceSec(tsDevice, now)

	var out []models.WAMetricPoint
	for _, it := range items {
		for _, spec := range specs[it.ID] {
			var v float64
			var ok bool
			if spec.Derived {
				v, ok = deriveMetric(spec.MetricID, it.Data)
			} else {
				v, ok = extractByPath(it.Data, spec.JSONPath, spec.Aggregate)
			}
			if !ok {
				continue
			}
			if !spec.Derived {
				v *= spec.Scale
			}
			out = append(out, models.WAMetricPoint{
				DeviceID: "", MetricID: spec.MetricID, Resolution: 60, TS: ts, Value: v,
			})
		}
	}
	return out
}

// metricSpecIndex 按批次指标 ID 分组的抽取规格（含运行期 DB 注册，P1 只用出厂表）。
func metricSpecIndex() map[string][]models.WAMetricRegistry {
	idx := make(map[string][]models.WAMetricRegistry)
	for _, m := range builtinMetricRegistry() {
		idx[m.SourceMetric] = append(idx[m.SourceMetric], m)
	}
	return idx
}

// extractByPath 按 JSONPath（支持 a.b 点路径）取数值；Aggregate=max/avg 时
// 对 data 的一级子对象逐个取值再聚合（多射频/多接口场景）。
func extractByPath(data json.RawMessage, path, aggregate string) (float64, bool) {
	if len(data) == 0 {
		return 0, false
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return 0, false
	}
	if v, ok := lookupPath(top, path); ok {
		return v, true
	}
	if aggregate == "" {
		return 0, false
	}
	// 一级展开：多射频/多接口对象逐个取值聚合
	var vals []float64
	for _, raw := range top {
		var sub map[string]json.RawMessage
		if err := json.Unmarshal(raw, &sub); err != nil {
			continue
		}
		if v, ok := lookupPath(sub, path); ok {
			vals = append(vals, v)
		}
	}
	if len(vals) == 0 {
		return 0, false
	}
	switch aggregate {
	case "max":
		m := vals[0]
		for _, v := range vals[1:] {
			if v > m {
				m = v
			}
		}
		return m, true
	case "avg":
		sum := 0.0
		for _, v := range vals {
			sum += v
		}
		return sum / float64(len(vals)), true
	case "min":
		m := vals[0]
		for _, v := range vals[1:] {
			if v < m {
				m = v
			}
		}
		return m, true
	}
	return 0, false
}

// lookupPath 在扁平或嵌套 map 中按点路径取数值（bool 转为 1/0）。
func lookupPath(top map[string]json.RawMessage, path string) (float64, bool) {
	cur := top
	for {
		seg := path
		rest := ""
		if i := strings.IndexByte(path, '.'); i >= 0 {
			seg, rest = path[:i], path[i+1:]
		}
		raw, ok := cur[seg]
		if !ok {
			return 0, false
		}
		if rest == "" {
			var v float64
			if numErr := json.Unmarshal(raw, &v); numErr == nil {
				return v, true
			}
			var b bool
			if boolErr := json.Unmarshal(raw, &b); boolErr == nil {
				if b {
					return 1, true
				}
				return 0, true
			}
			return 0, false
		}
		if err := json.Unmarshal(raw, &cur); err != nil {
			return 0, false
		}
		path = rest
	}
}

// deriveMetric 复合指标专用抽取（注册表 Derived=true 的项）。
func deriveMetric(metricID string, data json.RawMessage) (float64, bool) {
	switch metricID {
	case "F12_dns_ok":
		var d struct {
			OK *bool `json:"ok"`
		}
		if json.Unmarshal(data, &d) != nil || d.OK == nil {
			return 0, false
		}
		if *d.OK {
			return 1, true
		}
		return 0, true
	case "B3_avg_signal_dbm":
		return avgB3Signal(data)
	case "A9_soc_temp_c":
		// SoC 温度：temp_mc（毫摄氏度）兜底 temp_c
		var d struct {
			TempMC *float64 `json:"temp_mc"`
			TempC  *float64 `json:"temp_c"`
		}
		if json.Unmarshal(data, &d) != nil {
			return 0, false
		}
		switch {
		case d.TempMC != nil:
			return *d.TempMC / 1000, true
		case d.TempC != nil:
			return *d.TempC, true
		}
		return 0, false
	}
	return 0, false
}

// avgB3Signal 汇总所有射频所有终端的 signal 求平均（无终端时跳过）。
func avgB3Signal(data json.RawMessage) (float64, bool) {
	var ifaces map[string]struct {
		Count int `json:"count"`
		Stas  []struct {
			Signal *float64 `json:"signal"`
		} `json:"stas"`
	}
	if json.Unmarshal(data, &ifaces) != nil {
		return 0, false
	}
	sum, n := 0.0, 0
	for _, iface := range ifaces {
		for _, sta := range iface.Stas {
			if sta.Signal != nil {
				sum += *sta.Signal
				n++
			}
		}
	}
	if n == 0 {
		return 0, false
	}
	return sum / float64(n), true
}

// normalizeDeviceSec 设备时间统一为秒（毫秒输入自动降位；0/异常回退服务器时间）。
func normalizeDeviceSec(tsDevice, now int64) int64 {
	if tsDevice <= 0 {
		return now
	}
	if tsDevice > 1e12 { // 毫秒
		return tsDevice / 1000
	}
	return tsDevice
}
