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

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"frps_helper/models"
	"frps_helper/pkg/logger"
)

// seedAlertDefaults 启动播种（幂等）：
//  1. 注册表 upsert 出厂指标（含默认阈值）；
//  2. upsert 12 条内置规则（enabled=true，阈值与方案文档 §4.2 一致）；
//  3. auto_seed：注册表中有默认阈值但尚无对应规则的指标，生成 enabled=false 草稿规则。
func seedAlertDefaults(db *gorm.DB) error {
	registry := builtinMetricRegistry()
	for i := range registry {
		m := registry[i]
		upsert := db.Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "metric_id"}},
			DoUpdates: clause.AssignmentColumns([]string{
				"source_metric", "json_path", "aggregate", "scale", "unit", "desc", "derived",
				"default_warn_op", "default_warn_threshold", "default_warn_cycles",
				"default_crit_op", "default_crit_threshold", "default_crit_cycles",
				"default_severity", "default_cooldown_sec",
			}),
		}).Create(&m)
		if upsert.Error != nil {
			return upsert.Error
		}
	}

	for _, r := range builtinRules() {
		upsert := db.Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "rule_id"}},
			DoUpdates: clause.AssignmentColumns([]string{
				"name", "eval_type", "metric_id", "event_key", "op", "threshold", "for_cycles",
				"severity", "cooldown_sec", "notify",
			}),
		}).Create(&r)
		if upsert.Error != nil {
			return upsert.Error
		}
	}
	logger.Infof("[WA ALERT] seeded %d registry metrics + %d builtin rules", len(registry), len(builtinRules()))
	seedDraftRules(db, registry)
	return nil
}

// builtinRules 出厂 12 条内置规则（方案 §4.2），阈值均为经验默认值，可在 UI 调整。
func builtinRules() []models.WAAlertRule {
	notify, _ := json.Marshal([]string{"inbox", "webhook"})
	mk := func(ruleID, name, evalType, metricID, eventKey, op string, threshold float64,
		cycles int, severity string, cooldown int) models.WAAlertRule {
		return models.WAAlertRule{
			RuleID: ruleID, Name: name, Enabled: true, EvalType: evalType,
			MetricID: metricID, EventKey: eventKey, ScopeType: "all",
			Op: op, Threshold: threshold, ForCycles: cycles,
			Severity: severity, CooldownSec: cooldown, Notify: notify, CreatedBy: "system",
		}
	}
	return []models.WAAlertRule{
		mk("wa_offline", "上报断流", "offline", "", "offline", ">", 180, 1, "critical", 1800),
		mk("wa_boot", "设备重启", "event", "", "boot", "", 0, 1, "warning", 300),
		mk("wa_collector_degraded", "采集降级", "event", "", "collector_degraded", "", 0, 1, "critical", 600),
		mk("wa_cpu_high", "CPU 持续过高", "point", "E1_cpu_pct", "", ">", 90, 5, "warning", 1800),
		mk("wa_mem_low", "可用内存不足", "point", "E2_mem_avail_kb", "", "<", 32768, 5, "warning", 1800),
		mk("wa_soc_temp_high", "SoC 过温", "point", "A9_soc_temp_c", "", ">", 70, 10, "critical", 3600),
		mk("wa_radio_temp_high", "射频过温", "point", "A9r_radio_temp_c", "", ">", 65, 10, "critical", 3600),
		mk("wa_gateway_loss", "网关丢包", "point", "F6_gateway_loss_pct", "", ">", 5, 3, "warning", 1800),
		mk("wa_public_loss", "公网丢包", "point", "F7_public_loss_pct", "", ">", 5, 3, "warning", 1800),
		mk("wa_dns_fail", "DNS 探测失败", "point", "F12_dns_ok", "", "==", 0, 3, "warning", 1800),
		mk("wa_sta_signal_low", "终端信号差", "point", "B3_avg_signal_dbm", "", "<", -70, 10, "warning", 3600),
		mk("wa_conntrack_high", "conntrack 高水位", "point", "F13_conntrack_pct", "", ">", 80, 5, "warning", 1800),
	}
}

// seedDraftRules auto_seed：注册表有默认阈值但无对应规则的指标 → 生成草稿规则（enabled=false）。
func seedDraftRules(db *gorm.DB, registry []models.WAMetricRegistry) {
	var existing []string
	if err := db.Model(&models.WAAlertRule{}).Where("eval_type = ?", "point").
		Pluck("metric_id", &existing).Error; err != nil {
		return
	}
	covered := map[string]bool{}
	for _, v := range existing {
		covered[v] = true
	}
	notify, _ := json.Marshal([]string{"inbox"})
	created := 0
	for _, m := range registry {
		if covered[m.MetricID] {
			continue
		}
		hasDefault := (m.DefaultWarnOp != "" && m.DefaultWarnThreshold != 0) ||
			(m.DefaultCritOp != "" && m.DefaultCritThreshold != 0)
		if !hasDefault {
			continue
		}
		draft := models.WAAlertRule{
			RuleID:      "seed_" + strings.ToLower(m.MetricID),
			Name:        "自动播种：" + m.Desc,
			Enabled:     false,
			EvalType:    "point",
			MetricID:    m.MetricID,
			ScopeType:   "all",
			Op:          firstNonEmpty(m.DefaultWarnOp, m.DefaultCritOp),
			Threshold:   firstDefault(m.DefaultWarnThreshold, m.DefaultCritThreshold),
			ForCycles:   firstInt(m.DefaultWarnCycles, m.DefaultCritCycles, 1),
			Severity:    m.DefaultSeverity,
			CooldownSec: m.DefaultCooldownSec,
			Notify:      notify,
			CreatedBy:   "auto_seed",
		}
		if err := db.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "rule_id"}}, DoNothing: true}).
			Create(&draft).Error; err != nil {
			logger.Warnf("[WA ALERT] seed draft rule %s failed: %v", draft.RuleID, err)
			continue
		}
		created++
	}
	if created > 0 {
		logger.Infof("[WA ALERT] auto-seeded %d draft rule(s)", created)
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func firstDefault(vals ...float64) float64 {
	for _, v := range vals {
		if v != 0 {
			return v
		}
	}
	return 0
}

func firstInt(vals ...int) int {
	for _, v := range vals {
		if v != 0 {
			return v
		}
	}
	return 0
}
