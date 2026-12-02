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
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"github.com/google/uuid"

	"frps_helper/internal/metrics"
	"frps_helper/models"
	"frps_helper/pkg/logger"
)

// AlertConfig 告警引擎配置（webhook 渠道地址与 LLM 配置来自 config.yaml frpc 段）。
type AlertConfig struct {
	Enabled  bool
	Webhooks []string
	LLM      LLMConfig
}

// ruleSnap 规则缓存快照（评估只读，避免逐点查库）。
type ruleSnap struct {
	RuleID      string
	Name        string
	MetricID    string
	EventKey    string
	ScopeType   string
	ScopeValue  string
	Op          string
	Threshold   float64
	ForCycles   int
	Severity    string
	CooldownSec int
	Notify      []string
	Silence     []string
}

type streakState struct {
	hits   int // 连续满足条件周期数
	misses int // 连续不满足周期数（连续 2 个不满足则 resolve）
}

type engine struct {
	db      *gorm.DB
	cfg     AlertConfig
	rules   atomic.Pointer[[]ruleSnap]
	loaded  atomic.Int64
	streaks sync.Map // ruleID|deviceID → *streakState
}

// Eng 包级引擎实例（设备面入库与管理面共用；未初始化时各钩子为 no-op）。
var Eng = &engine{}

// InitAlertEngine 初始化引擎：播种内置规则、加载规则缓存。
func InitAlertEngine(db *gorm.DB, cfg AlertConfig) error {
	Eng.db = db
	Eng.cfg = cfg
	if db == nil {
		return fmt.Errorf("wifiagent alert: nil db")
	}
	if !cfg.Enabled {
		logger.Warnf("[WA ALERT] alert engine disabled by config (alert_enabled=false)")
		return nil
	}
	if err := seedAlertDefaults(db); err != nil {
		return fmt.Errorf("wifiagent alert: seed: %w", err)
	}
	Eng.loadRules()
	logger.Infof("[WA ALERT] alert engine started (webhooks=%d)", len(cfg.Webhooks))
	return nil
}

// OnBatch 入库后钩子：按批次类型分发到点评估或事件评估。抽取/评估失败只记日志。
func (e *engine) OnBatch(deviceID, tenant string, env *batchEnvelope) {
	if e.db == nil || !e.cfg.Enabled || env == nil {
		return
	}
	if env.Type == "event" {
		e.evalEventRules(deviceID, tenant, env.Key, env.TSDevice, env.Payload)
		return
	}
	for _, p := range extractMetrics(env.Payload, env.TSDevice) {
		p.DeviceID = deviceID
		upsert := e.db.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "device_id"}, {Name: "metric_id"}, {Name: "resolution"}, {Name: "ts"}},
			DoUpdates: clause.AssignmentColumns([]string{"value"}),
		}).Create(&p)
		if upsert.Error != nil {
			logger.Warnf("[WA ALERT] insert metric point failed device=%s metric=%s: %v", deviceID, p.MetricID, upsert.Error)
			continue
		}
		e.evalPointRules(deviceID, tenant, p)
	}
}

// ---- 规则缓存 ----

func (e *engine) loadRules() {
	var rows []models.WAAlertRule
	if err := e.db.Where("enabled = ?", true).Find(&rows).Error; err != nil {
		logger.Warnf("[WA ALERT] load rules failed: %v", err)
		return
	}
	snaps := make([]ruleSnap, 0, len(rows))
	for _, r := range rows {
		s := ruleSnap{
			RuleID: r.RuleID, Name: r.Name, MetricID: r.MetricID, EventKey: r.EventKey,
			ScopeType: r.ScopeType, ScopeValue: r.ScopeValue, Op: r.Op, Threshold: r.Threshold,
			ForCycles: r.ForCycles, Severity: r.Severity, CooldownSec: r.CooldownSec,
			Notify: parseStringList(r.Notify), Silence: parseStringList(r.SilenceWindows),
		}
		if s.ForCycles < 1 {
			s.ForCycles = 1
		}
		snaps = append(snaps, s)
	}
	e.rules.Store(&snaps)
	e.loaded.Store(time.Now().Unix())
}

func (e *engine) rulesFor(kind, key string) []ruleSnap {
	if time.Now().Unix()-e.loaded.Load() > 60 {
		e.loadRules()
	}
	all := e.rules.Load()
	if all == nil {
		return nil
	}
	var out []ruleSnap
	for _, r := range *all {
		switch kind {
		case "point":
			if r.MetricID == key {
				out = append(out, r)
			}
		case "event":
			if eventKeyMatch(r.EventKey, key) {
				out = append(out, r)
			}
		case "offline":
			if r.EventKey == "offline" {
				out = append(out, r)
			}
		}
	}
	return out
}

func (e *engine) scopeMatch(r ruleSnap, deviceID, tenant string) bool {
	switch strings.ToLower(r.ScopeType) {
	case "tenant":
		return r.ScopeValue != "" && r.ScopeValue == tenant
	case "device":
		return r.ScopeValue != "" && r.ScopeValue == deviceID
	default:
		return true
	}
}

// eventKeyMatch 规则 event_key 与设备上报 key 匹配：支持 "boot" 前缀匹配 "boot|start"。
func eventKeyMatch(ruleKey, devKey string) bool {
	if ruleKey == "" || devKey == "" {
		return false
	}
	return devKey == ruleKey || strings.HasPrefix(devKey, ruleKey+"|")
}

// ---- 点规则评估 ----

func (e *engine) evalPointRules(deviceID, tenant string, p models.WAMetricPoint) {
	for _, r := range e.rulesFor("point", p.MetricID) {
		if !e.scopeMatch(r, deviceID, tenant) {
			continue
		}
		key := r.RuleID + "|" + deviceID
		st := &streakState{}
		if v, ok := e.streaks.Load(key); ok {
			st = v.(*streakState)
		}
		if compareValue(p.Value, r.Op, r.Threshold) {
			st.misses = 0
			st.hits++
			e.streaks.Store(key, st)
			if st.hits >= r.ForCycles {
				ctxJSON, _ := json.Marshal(map[string]interface{}{
					"metric_id": p.MetricID, "value": p.Value, "threshold": r.Threshold,
					"op": r.Op, "consecutive": st.hits, "ts": p.TS,
				})
				e.fireAlert(r, deviceID, tenant, p.Value, ctxJSON)
			}
		} else {
			st.hits = 0
			st.misses++
			e.streaks.Store(key, st)
			if st.misses >= 2 {
				e.resolveFiring(r.RuleID, deviceID, "auto")
			}
		}
	}
}

// ---- 事件规则评估 ----

func (e *engine) evalEventRules(deviceID, tenant, key string, tsDevice int64, payload json.RawMessage) {
	if key == "" {
		return
	}
	for _, r := range e.rulesFor("event", key) {
		if !e.scopeMatch(r, deviceID, tenant) {
			continue
		}
		ctxJSON := payload
		if !json.Valid(ctxJSON) || len(ctxJSON) == 0 {
			ctxJSON, _ = json.Marshal(map[string]interface{}{"event_key": key})
		}
		e.fireAlert(r, deviceID, tenant, 0, ctxJSON)
	}
}

// ---- 离线规则（worker 周期评估）----

func (e *engine) evalOfflineRules(now time.Time) {
	for _, r := range e.rulesFor("offline", "offline") {
		timeout := int64(r.Threshold)
		if timeout <= 0 {
			timeout = 180
		}
		cutoff := now.Add(-time.Duration(timeout) * time.Second)

		var stale []models.WADeviceState
		if err := e.db.Where("last_seen < ?", cutoff).Find(&stale).Error; err != nil {
			logger.Warnf("[WA ALERT] offline scan failed: %v", err)
			continue
		}
		for _, d := range stale {
			if !e.scopeMatch(r, d.DeviceID, d.TenantOrgID) {
				continue
			}
			ctxJSON, _ := json.Marshal(map[string]interface{}{
				"last_seen": d.LastSeen.Format(time.RFC3339),
				"timeout_s": timeout, "boot_id": d.BootID,
			})
			e.fireAlert(r, d.DeviceID, d.TenantOrgID, float64(now.Unix()-d.LastSeen.Unix()), ctxJSON)
		}

		// 已恢复在线的设备自动 resolve 离线告警
		var firing []models.WAAlert
		if err := e.db.Where("rule_id = ? AND state = ?", r.RuleID, "firing").Find(&firing).Error; err != nil {
			continue
		}
		for _, a := range firing {
			var st models.WADeviceState
			if err := e.db.Where("device_id = ?", a.DeviceID).First(&st).Error; err != nil {
				continue
			}
			if st.LastSeen.After(cutoff) {
				e.resolveFiring(r.RuleID, a.DeviceID, "auto")
			}
		}
	}
}

// ---- 告警状态机 ----

func (e *engine) fireAlert(r ruleSnap, deviceID, tenant string, value float64, ctxJSON []byte) {
	if inSilenceWindow(r.Silence, time.Now()) {
		return
	}
	var existing models.WAAlert
	err := e.db.Where("rule_id = ? AND device_id = ? AND state = ?", r.RuleID, deviceID, "firing").
		First(&existing).Error
	if err == nil {
		// 已有同 key firing：更新上下文，不重复通知
		e.db.Model(&existing).Updates(map[string]interface{}{
			"metric_value": value, "context": ctxJSON,
		})
		return
	}
	// 冷却期：同 key 最近一条告警在 cooldown 内则不再新建
	var last models.WAAlert
	if e.db.Where("rule_id = ? AND device_id = ?", r.RuleID, deviceID).
		Order("fired_at DESC").First(&last).Error == nil &&
		time.Since(last.FiredAt) < time.Duration(r.CooldownSec)*time.Second {
		return
	}
	alert := models.WAAlert{
		AlertID:     newAlertID(),
		RuleID:      r.RuleID,
		DeviceID:    deviceID,
		TenantOrgID: tenant,
		Severity:    r.Severity,
		MetricID:    r.MetricID,
		MetricValue: value,
		Threshold:   r.Threshold,
		Op:          r.Op,
		Context:     ctxJSON,
		State:       "firing",
		FiredAt:     time.Now(),
	}
	if err := e.db.Create(&alert).Error; err != nil {
		logger.Warnf("[WA ALERT] create alert failed rule=%s device=%s: %v", r.RuleID, deviceID, err)
		return
	}
	metrics.WAAlertsFiredTotal.WithLabelValues(r.Severity).Inc()
	logger.Infof("[WA ALERT] fired rule=%s(%s) device=%s value=%.2f %s%.2f alert=%s",
		r.RuleID, r.Severity, deviceID, value, r.Op, r.Threshold, alert.AlertID)
	go dispatchNotify(&alert, r, e.cfg.Webhooks)
	// LLM 分析：按触发级别（默认 warning=黄色）异步调用大模型，结果落库不阻塞告警主流程
	if e.llmEnabledFor(alert.Severity) {
		go e.dispatchLLM(&alert, r)
	}
	e.recomputeColor(deviceID)
}

func (e *engine) resolveFiring(ruleID, deviceID, by string) {
	now := time.Now()
	res := e.db.Model(&models.WAAlert{}).
		Where("rule_id = ? AND device_id = ? AND state = ?", ruleID, deviceID, "firing").
		Updates(map[string]interface{}{
			"state": "resolved", "resolved_at": now, "resolved_by": by,
		})
	if res.Error == nil && res.RowsAffected > 0 {
		logger.Infof("[WA ALERT] resolved rule=%s device=%s by=%s", ruleID, deviceID, by)
		e.recomputeColor(deviceID)
	}
}

// recomputeColor 三色派生：firing 告警最高级别决定设备颜色（info 不参与）。
func (e *engine) recomputeColor(deviceID string) {
	var count int64
	if err := e.db.Model(&models.WAAlert{}).
		Where("device_id = ? AND state = ?", deviceID, "firing").Count(&count).Error; err != nil {
		return
	}
	color := "green"
	if count > 0 {
		var crit, warn int64
		e.db.Model(&models.WAAlert{}).Where("device_id = ? AND state = ? AND severity = ?", deviceID, "firing", "critical").Count(&crit)
		e.db.Model(&models.WAAlert{}).Where("device_id = ? AND state = ? AND severity = ?", deviceID, "firing", "warning").Count(&warn)
		switch {
		case crit > 0:
			color = "red"
		case warn > 0:
			color = "yellow"
		}
	}
	e.db.Model(&models.WADeviceState{}).Where("device_id = ?", deviceID).
		Update("health_color", color)
}

// ---- worker ----

// StartAlertWorker 启动后台周期任务：离线规则、规则失效清理、颜色兜底刷新、通知重试。
func StartAlertWorker(ctx context.Context) {
	if !Eng.cfg.Enabled || Eng.db == nil {
		return
	}
	go func() {
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				now := time.Now()
				Eng.evalOfflineRules(now)
				Eng.resolveDisabledRuleAlerts()
				Eng.sweepColors()
				Eng.retryNotify()
				Eng.retryLLM()
			}
		}
	}()
}

// resolveDisabledRuleAlerts 规则被禁用/删除后，其 firing 告警自动关闭。
func (e *engine) resolveDisabledRuleAlerts() {
	var firing []models.WAAlert
	if err := e.db.Where("state = ?", "firing").Find(&firing).Error; err != nil {
		return
	}
	for _, a := range firing {
		if a.RuleID == "wa_offline" {
			continue
		}
		var rule models.WAAlertRule
		if err := e.db.Where("rule_id = ?", a.RuleID).First(&rule).Error; err == nil && rule.Enabled {
			continue
		}
		e.resolveFiring(a.RuleID, a.DeviceID, "auto")
	}
}

// sweepColors 颜色兜底刷新（进程重启后 wa_device_state 颜色字段可能过期）。
func (e *engine) sweepColors() {
	var states []models.WADeviceState
	if err := e.db.Find(&states).Error; err != nil {
		return
	}
	for _, st := range states {
		var firing []models.WAAlert
		e.db.Where("device_id = ? AND state = ?", st.DeviceID, "firing").Find(&firing)
		color := "green"
		for _, a := range firing {
			if a.Severity == "critical" {
				color = "red"
				break
			}
			if a.Severity == "warning" && color != "red" {
				color = "yellow"
			}
		}
		if st.HealthColor != color {
			e.db.Model(&models.WADeviceState{}).Where("device_id = ?", st.DeviceID).
				Update("health_color", color)
		}
	}
}

// retryNotify 重试通知失败的 firing 告警。
func (e *engine) retryNotify() {
	var firing []models.WAAlert
	if err := e.db.Where("state = ? AND notified_at IS NULL", "firing").Find(&firing).Error; err != nil {
		return
	}
	for i := range firing {
		r := ruleSnap{RuleID: firing[i].RuleID, Severity: firing[i].Severity, Notify: []string{"webhook"}}
		go dispatchNotify(&firing[i], r, e.cfg.Webhooks)
	}
}

// ---- 工具 ----

func compareValue(v float64, op string, threshold float64) bool {
	switch strings.TrimSpace(op) {
	case ">":
		return v > threshold
	case "<":
		return v < threshold
	case ">=":
		return v >= threshold
	case "<=":
		return v <= threshold
	case "==":
		return v == threshold
	case "!=":
		return v != threshold
	}
	return false
}

// inSilenceWindow 静默窗口：["02:00-05:00"] 按每日时段判断。
func inSilenceWindow(windows []string, now time.Time) bool {
	if len(windows) == 0 {
		return false
	}
	cur := now.Hour()*60 + now.Minute()
	for _, w := range windows {
		w = strings.TrimSpace(w)
		if i := strings.IndexByte(w, '-'); i > 0 {
			start := parseHHMM(w[:i])
			end := parseHHMM(w[i+1:])
			if start >= 0 && end > start && cur >= start && cur < end {
				return true
			}
		}
	}
	return false
}

func parseHHMM(s string) int {
	s = strings.TrimSpace(s)
	parts := strings.SplitN(s, ":", 2)
	if len(parts) != 2 {
		return -1
	}
	var h, m int
	if _, err := fmt.Sscanf(parts[0]+":"+parts[1], "%d:%d", &h, &m); err != nil {
		return -1
	}
	return h*60 + m
}

func parseStringList(raw []byte) []string {
	if len(raw) == 0 {
		return nil
	}
	var out []string
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil
	}
	return out
}

func newAlertID() string {
	return strings.ReplaceAll(uuid.NewString(), "-", "")
}

// invalidateRulesCache 规则变更后立即刷新缓存。
func invalidateRulesCache() {
	if Eng.db != nil {
		Eng.loadRules()
	}
}
