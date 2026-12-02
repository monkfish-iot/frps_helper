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
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"gorm.io/datatypes"
	"gorm.io/gorm"

	"frps_helper/models"
	"frps_helper/pkg/logger"
)

// LLMConfig LLM 告警分析配置（OpenAI 兼容 /chat/completions；main.go 从 frpc.alert_llm 段映射）。
type LLMConfig struct {
	Enabled       bool
	APIURL        string
	APIKey        string
	Model         string
	TimeoutSec    int
	MaxTokens     int
	Temperature   float64
	MaxDailyCalls int
	Trigger       string // warning（默认，仅黄色）/critical/all
	PromptExtra   string
}

// llmAttemptMax 单条告警 LLM 分析最大尝试次数（worker 重试护栏）。
const llmAttemptMax = 2

// 进程内每日调用计数（重启归零；跨实例不共享，仅作成本护栏）。
var (
	llmMu    sync.Mutex
	llmDay   string
	llmCalls int
)

// llmEnabledFor 判断指定严重级别的告警是否触发 LLM 分析。
func (e *engine) llmEnabledFor(severity string) bool {
	c := e.cfg.LLM
	if !c.Enabled || c.APIURL == "" || c.Model == "" {
		return false
	}
	switch c.Trigger {
	case "critical":
		return severity == "critical"
	case "all":
		return true
	default: // warning：黄色告警触发（项目需求），critical 可配 critical/all 扩展
		return severity == "warning"
	}
}

// llmAllowCall 每日调用上限检查；通过则计数并返回 true。
func llmAllowCall(max int) bool {
	if max <= 0 {
		return true
	}
	llmMu.Lock()
	defer llmMu.Unlock()
	today := time.Now().Format("2006-01-02")
	if llmDay != today {
		llmDay = today
		llmCalls = 0
	}
	if llmCalls >= max {
		return false
	}
	llmCalls++
	return true
}

// dispatchLLM 对单条告警执行 LLM 分析并落库（fireAlert goroutine 与 worker 重试共用）。
// 状态机：空 → pending → ok / failed；llm_attempts 达到上限后不再重试。
func (e *engine) dispatchLLM(a *models.WAAlert, r ruleSnap) {
	c := e.cfg.LLM
	now := time.Now()

	res := e.db.Model(&models.WAAlert{}).
		Where("id = ? AND llm_attempts < ?", a.ID, llmAttemptMax).
		Updates(map[string]interface{}{
			"llm_status":   "pending",
			"llm_attempts": gorm.Expr("llm_attempts + 1"),
		})
	if res.Error != nil || res.RowsAffected == 0 {
		logger.Warnf("[WA ALERT][LLM] skip dispatch alert=%s (attempts exhausted)", a.AlertID)
		return
	}
	a.LLMAttempts++

	if !llmAllowCall(c.MaxDailyCalls) {
		e.db.Model(&models.WAAlert{}).Where("id = ?", a.ID).Updates(map[string]interface{}{
			"llm_status": "failed", "llm_analysis": "已达每日 LLM 调用上限（成本护栏），未分析", "llm_analyzed_at": now,
		})
		logger.Warnf("[WA ALERT][LLM] daily cap reached (%d), alert=%s marked failed", c.MaxDailyCalls, a.AlertID)
		return
	}

	system, user := buildLLMPrompt(c, a, r, e.recentPoints(a.DeviceID, a.MetricID, 20))
	answer, err := callChatCompletions(c, system, user)
	if err != nil {
		logger.Warnf("[WA ALERT][LLM] analyze failed alert=%s: %v", a.AlertID, err)
		e.db.Model(&models.WAAlert{}).Where("id = ?", a.ID).Updates(map[string]interface{}{
			"llm_status": "failed", "llm_analysis": truncateStr(err.Error(), 500), "llm_analyzed_at": now,
		})
		return
	}
	logger.Infof("[WA ALERT][LLM] analysis done alert=%s (%d chars)", a.AlertID, len(answer))
	e.db.Model(&models.WAAlert{}).Where("id = ?", a.ID).Updates(map[string]interface{}{
		"llm_status": "ok", "llm_analysis": answer, "llm_analyzed_at": now,
	})
}

// retryLLM worker 周期重试：firing 且 llm_status ∈ {pending,failed} 且未达尝试上限。
func (e *engine) retryLLM() {
	if !e.cfg.LLM.Enabled {
		return
	}
	var firing []models.WAAlert
	if err := e.db.Where("state = ? AND llm_status IN ('pending','failed') AND llm_attempts < ?",
		"firing", llmAttemptMax).Find(&firing).Error; err != nil {
		return
	}
	for i := range firing {
		if !e.llmEnabledFor(firing[i].Severity) {
			continue
		}
		go e.dispatchLLM(&firing[i], e.ruleSnapFor(firing[i].RuleID))
	}
}

// ruleSnapFor 按 rule_id 加载规则快照（LLM prompt 与重试路径使用）。
func (e *engine) ruleSnapFor(ruleID string) ruleSnap {
	var r models.WAAlertRule
	if err := e.db.Where("rule_id = ?", ruleID).First(&r).Error; err != nil {
		return ruleSnap{RuleID: ruleID}
	}
	s := ruleSnap{
		RuleID: r.RuleID, Name: r.Name, MetricID: r.MetricID, EventKey: r.EventKey,
		ScopeType: r.ScopeType, ScopeValue: r.ScopeValue, Op: r.Op, Threshold: r.Threshold,
		ForCycles: r.ForCycles, Severity: r.Severity, CooldownSec: r.CooldownSec,
		Notify: parseStringList(r.Notify), Silence: parseStringList(r.SilenceWindows),
	}
	if s.ForCycles < 1 {
		s.ForCycles = 1
	}
	return s
}

// recentPoints 拉取设备某指标最近 n 个采样点（时间升序），供 LLM 分析趋势。
func (e *engine) recentPoints(deviceID, metricID string, n int) []models.WAMetricPoint {
	if metricID == "" {
		return nil
	}
	var pts []models.WAMetricPoint
	if err := e.db.Where("device_id = ? AND metric_id = ?", deviceID, metricID).
		Order("ts DESC").Limit(n).Find(&pts).Error; err != nil {
		return nil
	}
	for i, j := 0, len(pts)-1; i < j; i, j = i+1, j-1 {
		pts[i], pts[j] = pts[j], pts[i]
	}
	return pts
}

// buildLLMPrompt 构造 system/user 提示词：告警要素 + 近期采样序列 + 上下文。
func buildLLMPrompt(c LLMConfig, a *models.WAAlert, r ruleSnap, points []models.WAMetricPoint) (system, user string) {
	system = "你是网络设备的运维分析助手。给定一条监控告警及其近期指标序列，用中文输出：" +
		"1) 一句话结论；2) 可能原因（最多 3 条）；3) 建议动作（最多 3 条，具体到命令或检查项）。" +
		"回答控制在 300 字以内，用简洁条目列表，不要复述输入数据。"
	if c.PromptExtra != "" {
		system += "\n背景知识：" + c.PromptExtra
	}

	var b strings.Builder
	fmt.Fprintf(&b, "告警：%s（%s，级别 %s）\n", r.Name, a.RuleID, a.Severity)
	fmt.Fprintf(&b, "设备：%s\n", a.DeviceID)
	fmt.Fprintf(&b, "触发时间：%s\n", a.FiredAt.Format("2006-01-02 15:04:05"))
	if a.MetricID != "" {
		fmt.Fprintf(&b, "指标：%s 当前值 %.2f，触发条件 %s %.2f，连续 %d 个采样周期\n",
			a.MetricID, a.MetricValue, a.Op, a.Threshold, r.ForCycles)
	} else {
		fmt.Fprintf(&b, "类型：事件/离线告警，阈值参数 %.2f\n", a.Threshold)
	}
	if len(points) > 0 {
		b.WriteString("该指标最近采样（时间 → 值）：\n")
		for _, p := range points {
			fmt.Fprintf(&b, "- %s → %.2f\n", time.Unix(p.TS, 0).Format("01-02 15:04"), p.Value)
		}
	}
	if len(a.Context) > 0 {
		fmt.Fprintf(&b, "上下文：%s", string(a.Context))
	}
	return system, strings.TrimSpace(b.String())
}

// chatMessage / chatRequest / chatResponse OpenAI 兼容 chat/completions 协议体。
type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatRequest struct {
	Model       string        `json:"model"`
	Messages    []chatMessage `json:"messages"`
	MaxTokens   int           `json:"max_tokens"`
	Temperature float64       `json:"temperature"`
}

type chatResponse struct {
	Choices []struct {
		Message chatMessage `json:"message"`
	} `json:"choices"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

// callChatCompletions 调用 OpenAI 兼容接口，返回第一条回答文本。
func callChatCompletions(c LLMConfig, system, user string) (string, error) {
	timeout := time.Duration(c.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	body, err := json.Marshal(chatRequest{
		Model: c.Model,
		Messages: []chatMessage{
			{Role: "system", Content: system},
			{Role: "user", Content: user},
		},
		MaxTokens:   c.MaxTokens,
		Temperature: c.Temperature,
	})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequest(http.MethodPost, c.APIURL, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.APIKey)
	}
	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return "", fmt.Errorf("llm http %d: %s", resp.StatusCode, truncateStr(string(raw), 300))
	}
	var out chatResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", fmt.Errorf("llm bad json: %w", err)
	}
	if out.Error != nil && out.Error.Message != "" {
		return "", fmt.Errorf("llm api: %s", out.Error.Message)
	}
	if len(out.Choices) == 0 || out.Choices[0].Message.Content == "" {
		return "", fmt.Errorf("llm empty answer")
	}
	return strings.TrimSpace(out.Choices[0].Message.Content), nil
}

// llmTest 用一条合成告警验证 LLM 配置连通性（不落库；供 7443 llm_test 接口使用）。
func (e *engine) llmTest() (string, error) {
	c := e.cfg.LLM
	if !c.Enabled || c.APIURL == "" || c.Model == "" {
		return "", fmt.Errorf("LLM 分析未启用（需配置 frpc.alert_llm 的 enabled/api_url/model）")
	}
	testAlert := &models.WAAlert{
		AlertID: "test", RuleID: "wa_test", DeviceID: "test-device-001",
		Severity: "warning", MetricID: "E1_cpu_pct", MetricValue: 95.5,
		Threshold: 90, Op: ">", FiredAt: time.Now(),
		Context: datatypes.JSON(`{"metric_id":"E1_cpu_pct","value":95.5,"threshold":90,"op":">","consecutive":5}`),
	}
	r := ruleSnap{RuleID: "wa_test", Name: "CPU 持续过高（连通性测试）", MetricID: "E1_cpu_pct",
		Op: ">", Threshold: 90, ForCycles: 5}
	system, user := buildLLMPrompt(c, testAlert, r, nil)
	return callChatCompletions(c, system, user)
}

func truncateStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
