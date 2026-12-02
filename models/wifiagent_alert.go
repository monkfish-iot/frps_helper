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

import (
	"time"

	"gorm.io/datatypes"
)

// WAMetricPoint 从 wifiagent KPI 批次抽取的标准化指标点（resolution=60 秒粒度）。
type WAMetricPoint struct {
	ID         uint64    `json:"id" gorm:"column:id;primaryKey;autoIncrement"`
	DeviceID   string    `json:"device_id" gorm:"column:device_id;size:64;uniqueIndex:idx_wa_point_key,priority:1"`
	MetricID   string    `json:"metric_id" gorm:"column:metric_id;size:64;uniqueIndex:idx_wa_point_key,priority:2"`
	Resolution int       `json:"resolution" gorm:"column:resolution;uniqueIndex:idx_wa_point_key,priority:3;default:60"`
	TS         int64     `json:"ts" gorm:"column:ts;uniqueIndex:idx_wa_point_key,priority:4"`
	Value      float64   `json:"value" gorm:"column:value"`
	ReceivedAt time.Time `json:"received_at" gorm:"column:received_at;autoCreateTime"`
}

func (WAMetricPoint) TableName() string { return "wa_metric_points" }

// WAMetricRegistry 指标注册表：声明批次指标到标准指标的映射与默认阈值。
// 新增监控指标只需注册一条记录，抽取与评估零代码改动。
type WAMetricRegistry struct {
	MetricID    string  `json:"metric_id" gorm:"column:metric_id;primaryKey;size:64"`
	SourceMetric string `json:"source_metric" gorm:"column:source_metric;size:32"`
	JSONPath    string  `json:"json_path" gorm:"column:json_path;size:128"`
	Aggregate   string  `json:"aggregate" gorm:"column:aggregate;size:16;default:none"` // none/avg/max/min
	Scale       float64 `json:"scale" gorm:"column:scale;default:1"`
	Unit        string  `json:"unit" gorm:"column:unit;size:16"`
	Desc        string  `json:"desc" gorm:"column:desc;size:128"`
	DefaultWarnOp        string  `json:"default_warn_op" gorm:"column:default_warn_op;size:4"`
	DefaultWarnThreshold float64 `json:"default_warn_threshold" gorm:"column:default_warn_threshold"`
	DefaultWarnCycles    int     `json:"default_warn_cycles" gorm:"column:default_warn_cycles;default:1"`
	DefaultCritOp        string  `json:"default_crit_op" gorm:"column:default_crit_op;size:4"`
	DefaultCritThreshold float64 `json:"default_crit_threshold" gorm:"column:default_crit_threshold"`
	DefaultCritCycles    int     `json:"default_crit_cycles" gorm:"column:default_crit_cycles;default:1"`
	DefaultSeverity      string  `json:"default_severity" gorm:"column:default_severity;size:16;default:warning"`
	DefaultCooldownSec   int     `json:"default_cooldown_sec" gorm:"column:default_cooldown_sec;default:1800"`
	// Derived 表示需要专用抽取函数（B3 平均信号等复合指标），路径抽取不适用。
	Derived bool `json:"derived" gorm:"column:derived;default:false"`
}

func (WAMetricRegistry) TableName() string { return "wa_metric_registry" }

// WAAlertRule 告警规则（阈值全部可配置；scope 支持 all/tenant/device 三级覆盖）。
type WAAlertRule struct {
	ID          uint64    `json:"id" gorm:"column:id;primaryKey;autoIncrement"`
	RuleID      string    `json:"rule_id" gorm:"column:rule_id;size:64;uniqueIndex:idx_wa_rule_id"`
	Name        string    `json:"name" gorm:"column:name;size:128"`
	Enabled     bool      `json:"enabled" gorm:"column:enabled;default:false"`
	EvalType    string    `json:"eval_type" gorm:"column:eval_type;size:16;default:point"` // point/event/offline
	MetricID    string    `json:"metric_id" gorm:"column:metric_id;size:64;index:idx_wa_rule_metric"`
	EventKey    string    `json:"event_key" gorm:"column:event_key;size:128"`
	ScopeType   string    `json:"scope_type" gorm:"column:scope_type;size:16;default:all"` // all/tenant/device
	ScopeValue  string    `json:"scope_value" gorm:"column:scope_value;size:64"`
	Op          string    `json:"op" gorm:"column:op;size:4"`
	Threshold   float64   `json:"threshold" gorm:"column:threshold"`
	ForCycles   int       `json:"for_cycles" gorm:"column:for_cycles;default:1"`
	Severity    string    `json:"severity" gorm:"column:severity;size:16;default:warning"` // warning/critical/info
	CooldownSec int       `json:"cooldown_sec" gorm:"column:cooldown_sec;default:1800"`
	Notify      datatypes.JSON `json:"notify" gorm:"column:notify"`                    // ["inbox","webhook"]
	SilenceWindows datatypes.JSON `json:"silence_windows" gorm:"column:silence_windows"` // ["02:00-05:00"]
	CreatedBy   string    `json:"created_by" gorm:"column:created_by;size:64"`
	UpdatedAt   time.Time `json:"updated_at" gorm:"column:updated_at;autoUpdateTime"`
}

func (WAAlertRule) TableName() string { return "wa_alert_rules" }

// WAAlert 告警实例：firing → resolved（auto/manual）。
type WAAlert struct {
	ID          uint64         `json:"id" gorm:"column:id;primaryKey;autoIncrement"`
	AlertID     string         `json:"alert_id" gorm:"column:alert_id;size:36;uniqueIndex:idx_wa_alert_id"`
	RuleID      string         `json:"rule_id" gorm:"column:rule_id;size:64;index:idx_wa_alert_rule"`
	DeviceID    string         `json:"device_id" gorm:"column:device_id;size:64;index:idx_wa_alert_dev"`
	TenantOrgID string         `json:"tenant_org_id" gorm:"column:tenant_org_id;size:64"`
	Severity    string         `json:"severity" gorm:"column:severity;size:16"`
	MetricID    string         `json:"metric_id" gorm:"column:metric_id;size:64"`
	MetricValue float64        `json:"metric_value" gorm:"column:metric_value"`
	Threshold   float64        `json:"threshold" gorm:"column:threshold"`
	Op          string         `json:"op" gorm:"column:op;size:4"`
	Context     datatypes.JSON `json:"context" gorm:"column:context"`
	State       string         `json:"state" gorm:"column:state;size:16;default:firing;index:idx_wa_alert_state"` // firing/resolved
	FiredAt     time.Time      `json:"fired_at" gorm:"column:fired_at"`
	ResolvedAt  *time.Time     `json:"resolved_at" gorm:"column:resolved_at"`
	ResolvedBy  string         `json:"resolved_by" gorm:"column:resolved_by;size:64"`
	NotifiedAt  *time.Time     `json:"notified_at" gorm:"column:notified_at"`
	NotifyError string         `json:"notify_error" gorm:"column:notify_error;size:512"`

	// LLM 分析（P2）：黄色/配置级别告警触发大模型分析，结果落库供 UI 展示。
	LLMAnalysis   string     `json:"llm_analysis" gorm:"column:llm_analysis;type:text"` // 分析结论（结论/可能原因/建议动作）
	LLMStatus     string     `json:"llm_status" gorm:"column:llm_status;size:16"`       // 空=未请求 / pending / ok / failed
	LLMAttempts   int        `json:"llm_attempts" gorm:"column:llm_attempts;default:0"` // 已尝试次数（worker 重试上限 2）
	LLMAnalyzedAt *time.Time `json:"llm_analyzed_at" gorm:"column:llm_analyzed_at"`
}

func (WAAlert) TableName() string { return "wa_alerts" }
