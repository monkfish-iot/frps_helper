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
	"net/http"
	"strings"
	"time"

	"frps_helper/models"
)

// registerAlertManage 在 7443 管理面注册告警引擎接口（供 MonkFish-UI 代理）。
func registerAlertManage(mux *http.ServeMux, m *manageHandler) {
	mux.HandleFunc("/api/v1/wifiagent/alerts", m.handleAlerts)
	mux.HandleFunc("/api/v1/wifiagent/alerts/resolve", m.handleAlertResolve)
	mux.HandleFunc("/api/v1/wifiagent/alerts/webhook_test", m.handleAlertWebhookTest)
	mux.HandleFunc("/api/v1/wifiagent/alerts/llm_test", m.handleAlertLLMTest)
	mux.HandleFunc("/api/v1/wifiagent/rules", m.handleRules)
	mux.HandleFunc("/api/v1/wifiagent/metrics", m.handleMetricRegistry)
}

// handleAlerts GET 告警列表：device_id/state/severity/rule_id/since/until 分页。
func (m *manageHandler) handleAlerts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeManage(w, codeManageBad, "method not allowed", nil)
		return
	}
	q := r.URL.Query()
	page, size := pageParams(q)
	dbq := m.db.Model(&models.WAAlert{})
	if v := strings.TrimSpace(q.Get("device_id")); v != "" {
		dbq = dbq.Where("device_id = ?", v)
	}
	switch strings.TrimSpace(q.Get("state")) {
	case "firing":
		dbq = dbq.Where("state = ?", "firing")
	case "resolved":
		dbq = dbq.Where("state = ?", "resolved")
	}
	if v := strings.TrimSpace(q.Get("severity")); v != "" {
		dbq = dbq.Where("severity = ?", v)
	}
	if v := strings.TrimSpace(q.Get("rule_id")); v != "" {
		dbq = dbq.Where("rule_id = ?", v)
	}
	dbq = timeFiltersColumn(dbq, q, "fired_at")
	var total int64
	if err := dbq.Count(&total).Error; err != nil {
		writeManage(w, codeManageBad, "query failed", nil)
		return
	}
	var items []models.WAAlert
	if err := dbq.Order("fired_at DESC").Limit(size).Offset((page - 1) * size).
		Find(&items).Error; err != nil {
		writeManage(w, codeManageBad, "query failed", nil)
		return
	}
	writeManage(w, codeManageOK, "ok", pageResult{Total: total, Page: page, PageSize: size, Items: items})
}

// handleAlertResolve POST 标记告警解决：{alert_id, resolved_by}。
func (m *manageHandler) handleAlertResolve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeManage(w, codeManageBad, "method not allowed", nil)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var req struct {
		AlertID    string `json:"alert_id"`
		ResolvedBy string `json:"resolved_by"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.AlertID) == "" {
		writeManage(w, codeManageBad, "alert_id required", nil)
		return
	}
	now := time.Now()
	res := m.db.Model(&models.WAAlert{}).
		Where("alert_id = ? AND state = ?", strings.TrimSpace(req.AlertID), "firing").
		Updates(map[string]interface{}{
			"state": "resolved", "resolved_at": now,
			"resolved_by": firstNonEmpty(strings.TrimSpace(req.ResolvedBy), "manual"),
		})
	if res.Error != nil {
		writeManage(w, codeManageBad, "update failed", nil)
		return
	}
	if res.RowsAffected == 0 {
		writeManage(w, codeManageBad, "not found or already resolved", nil)
		return
	}
	var alert models.WAAlert
	m.db.Where("alert_id = ?", req.AlertID).First(&alert)
	if Eng.db != nil {
		Eng.recomputeColor(alert.DeviceID)
	}
	writeManage(w, codeManageOK, "ok", map[string]interface{}{"alert_id": req.AlertID, "resolved_at": now})
}

// handleAlertWebhookTest POST 向配置的 webhook 地址发送测试告警，返回各地址结果。
func (m *manageHandler) handleAlertWebhookTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeManage(w, codeManageBad, "method not allowed", nil)
		return
	}
	payload := buildAlertPayload(&models.WAAlert{
		AlertID: "test-" + newAlertID()[:12],
		RuleID:  "webhook_test", DeviceID: "test-device",
		Severity: "warning", MetricID: "test_metric",
		MetricValue: 95.5, Threshold: 90, Op: ">",
		FiredAt: time.Now(),
	}, "Webhook 测试告警")
	results := make([]map[string]interface{}, 0, len(Eng.cfg.Webhooks))
	for _, url := range Eng.cfg.Webhooks {
		err := dispatchAlertWebhook(url, payload)
		item := map[string]interface{}{"url": url, "ok": err == nil}
		if err != nil {
			item["error"] = err.Error()
		}
		results = append(results, item)
	}
	writeManage(w, codeManageOK, "ok", results)
}

// handleAlertLLMTest POST 用合成告警验证 LLM 配置连通性，返回分析文本或错误。
func (m *manageHandler) handleAlertLLMTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeManage(w, codeManageBad, "method not allowed", nil)
		return
	}
	answer, err := Eng.llmTest()
	if err != nil {
		writeManage(w, codeManageBad, err.Error(), nil)
		return
	}
	writeManage(w, codeManageOK, "ok", map[string]string{"analysis": answer})
}

// handleRules GET 规则列表 / PUT 更新规则（可配置阈值入口）。
func (m *manageHandler) handleRules(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		m.listRules(w, r)
	case http.MethodPut, http.MethodPost:
		m.updateRule(w, r)
	default:
		writeManage(w, codeManageBad, "method not allowed", nil)
	}
}

func (m *manageHandler) listRules(w http.ResponseWriter, r *http.Request) {
	var items []models.WAAlertRule
	if err := m.db.Order("id ASC").Find(&items).Error; err != nil {
		writeManage(w, codeManageBad, "query failed", nil)
		return
	}
	writeManage(w, codeManageOK, "ok", items)
}

// updateRule 规则更新：rule_id 必填，其余字段可选更新；变更后立即刷新评估缓存。
func (m *manageHandler) updateRule(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16384)
	var req map[string]interface{}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeManage(w, codeManageBad, "bad json", nil)
		return
	}
	ruleID, _ := req["rule_id"].(string)
	ruleID = strings.TrimSpace(ruleID)
	if ruleID == "" {
		writeManage(w, codeManageBad, "rule_id required", nil)
		return
	}
	updates := map[string]interface{}{}
	if v, ok := req["name"].(string); ok {
		updates["name"] = v
	}
	if v, ok := req["enabled"].(bool); ok {
		updates["enabled"] = v
	}
	if v, ok := req["op"].(string); ok && isValidOp(v) {
		updates["op"] = v
	}
	if v, ok := req["threshold"].(float64); ok {
		updates["threshold"] = v
	}
	if v, ok := req["for_cycles"].(float64); ok && v >= 1 {
		updates["for_cycles"] = int(v)
	}
	if v, ok := req["severity"].(string); ok && isValidSeverity(v) {
		updates["severity"] = v
	}
	if v, ok := req["cooldown_sec"].(float64); ok && v >= 0 {
		updates["cooldown_sec"] = int(v)
	}
	if v, ok := req["scope_type"].(string); ok && isValidScope(v) {
		updates["scope_type"] = v
	}
	if v, ok := req["scope_value"].(string); ok {
		updates["scope_value"] = v
	}
	if v, ok := req["silence_windows"].([]interface{}); ok {
		raw, _ := json.Marshal(v)
		updates["silence_windows"] = raw
	}
	if v, ok := req["notify"].([]interface{}); ok {
		raw, _ := json.Marshal(v)
		updates["notify"] = raw
	}
	if len(updates) == 0 {
		writeManage(w, codeManageBad, "no updatable fields", nil)
		return
	}
	res := m.db.Model(&models.WAAlertRule{}).Where("rule_id = ?", ruleID).Updates(updates)
	if res.Error != nil {
		writeManage(w, codeManageBad, "update failed", nil)
		return
	}
	if res.RowsAffected == 0 {
		writeManage(w, codeManageBad, "rule not found", nil)
		return
	}
	invalidateRulesCache()
	var rule models.WAAlertRule
	m.db.Where("rule_id = ?", ruleID).First(&rule)
	writeManage(w, codeManageOK, "ok", rule)
}

// handleMetricRegistry GET 指标注册表列表（含默认阈值）。
func (m *manageHandler) handleMetricRegistry(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeManage(w, codeManageBad, "method not allowed", nil)
		return
	}
	var items []models.WAMetricRegistry
	if err := m.db.Order("metric_id ASC").Find(&items).Error; err != nil {
		writeManage(w, codeManageBad, "query failed", nil)
		return
	}
	writeManage(w, codeManageOK, "ok", items)
}

func isValidOp(v string) bool {
	switch v {
	case ">", "<", ">=", "<=", "==", "!=":
		return true
	}
	return false
}

func isValidSeverity(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "info", "warning", "critical":
		return true
	}
	return false
}

func isValidScope(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "all", "tenant", "device":
		return true
	}
	return false
}
