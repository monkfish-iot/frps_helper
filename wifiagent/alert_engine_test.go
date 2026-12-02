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
	"fmt"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/datatypes"
	"gorm.io/gorm"

	"frps_helper/models"
)

// datatypesJSON 便捷转换：json.RawMessage → datatypes.JSON。
func datatypesJSON(raw json.RawMessage) datatypes.JSON {
	return datatypes.JSON(raw)
}

func alertTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	dsn := fmt.Sprintf("file:wa_alert_test_%d?mode=memory&cache=shared", time.Now().UnixNano())
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if err := db.AutoMigrate(&models.WADeviceState{}, &models.WABatch{},
		&models.WAEvent{}, &models.WAGap{}, &models.WAConfig{},
		&models.WACommand{}, &models.Device{},
		&models.WAMetricPoint{}, &models.WAMetricRegistry{},
		&models.WAAlertRule{}, &models.WAAlert{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return db
}

// resetEngine 让每个用例拿到干净的引擎实例。
func resetEngine(db *gorm.DB, webhooks []string) *engine {
	Eng = &engine{db: db, cfg: AlertConfig{Enabled: true, Webhooks: webhooks}}
	if err := seedAlertDefaults(db); err != nil {
		panic(err)
	}
	Eng.loadRules()
	return Eng
}

var kpiTSCounter = time.Now().UnixMilli()

func kpiBatch(metricID string, data string) *batchEnvelope {
	kpiTSCounter += 60_000 // 每批时间戳递增 1 分钟，模拟连续采集周期
	return &batchEnvelope{BootID: "b1", BatchType: "kpi", SeqFrom: 1, SeqTo: 1,
		TSDevice: kpiTSCounter,
		Payload:  json.RawMessage(fmt.Sprintf(`[{"id":%q,"data":%s}]`, metricID, data))}
}

func firingCount(t *testing.T, db *gorm.DB, ruleID string) int64 {
	t.Helper()
	var n int64
	if err := db.Model(&models.WAAlert{}).Where("rule_id = ? AND state = ?", ruleID, "firing").
		Count(&n).Error; err != nil {
		t.Fatalf("count: %v", err)
	}
	return n
}

// TestPointRuleFireAndResolve：连续 5 周期 CPU>90% 触发；连续 2 周期回落自动 resolve。
func TestPointRuleFireAndResolve(t *testing.T) {
	db := alertTestDB(t)
	e := resetEngine(db, nil)
	db.Create(&models.WADeviceState{DeviceID: "dev1", TenantOrgID: "default", BootID: "b1", LastSeen: time.Now()})

	// 4 个周期：未达 for_cycles=5，不应触发
	for i := 0; i < 4; i++ {
		e.OnBatch("dev1", "default", kpiBatch("E1", `{"cpu_usage_permille":950}`))
	}
	if n := firingCount(t, db, "wa_cpu_high"); n != 0 {
		t.Fatalf("expected no alert before 5 cycles, got %d", n)
	}
	// 第 5 个周期：触发
	e.OnBatch("dev1", "default", kpiBatch("E1", `{"cpu_usage_permille":960}`))
	if n := firingCount(t, db, "wa_cpu_high"); n != 1 {
		t.Fatalf("expected 1 firing alert, got %d", n)
	}
	// 第 6 个周期仍超标：不重复创建
	e.OnBatch("dev1", "default", kpiBatch("E1", `{"cpu_usage_permille":980}`))
	if n := firingCount(t, db, "wa_cpu_high"); n != 1 {
		t.Fatalf("expected still 1 firing alert, got %d", n)
	}
	// 回落 1 个周期：仍 firing
	e.OnBatch("dev1", "default", kpiBatch("E1", `{"cpu_usage_permille":300}`))
	if n := firingCount(t, db, "wa_cpu_high"); n != 1 {
		t.Fatalf("expected firing after 1 miss cycle, got %d", n)
	}
	// 回落第 2 个周期：自动 resolve
	e.OnBatch("dev1", "default", kpiBatch("E1", `{"cpu_usage_permille":300}`))
	if n := firingCount(t, db, "wa_cpu_high"); n != 0 {
		t.Fatalf("expected resolved after 2 miss cycles, got %d firing", n)
	}
	var resolved models.WAAlert
	if err := db.Where("rule_id = ?", "wa_cpu_high").First(&resolved).Error; err != nil {
		t.Fatalf("query alert: %v", err)
	}
	if resolved.State != "resolved" || resolved.ResolvedBy != "auto" {
		t.Fatalf("unexpected resolved alert: %+v", resolved)
	}
	// 指标点已入库
	var points int64
	db.Model(&models.WAMetricPoint{}).Where("device_id = ? AND metric_id = ?", "dev1", "E1_cpu_pct").Count(&points)
	if points != 8 {
		t.Fatalf("expected 8 metric points, got %d", points)
	}
}

// TestExtractMetrics：派生指标（A9r 多射频取最大、B3 平均信号、F12 布尔）。
func TestExtractMetrics(t *testing.T) {
	payload := json.RawMessage(`[
		{"id":"A9r","data":{"phy0-ap0":{"temp_mc":39000},"phy1-ap0":{"temp_mc":51000}}},
		{"id":"B3","data":{"phy0-ap0":{"count":2,"stas":[{"signal":-45},{"signal":-65}]},"phy1-ap0":{"count":0,"stas":[]}}},
		{"id":"F12","data":{"ok":false}},
		{"id":"E1","data":{"cpu_usage_permille":432}}
	]`)
	points := extractMetrics(payload, time.Now().UnixMilli())
	got := map[string]float64{}
	for _, p := range points {
		got[p.MetricID] = p.Value
	}
	if v := got["A9r_radio_temp_c"]; v != 51.0 {
		t.Fatalf("A9r max temp: got %v want 51", v)
	}
	if v := got["B3_avg_signal_dbm"]; v != -55 {
		t.Fatalf("B3 avg signal: got %v want -55", v)
	}
	if v := got["F12_dns_ok"]; v != 0 {
		t.Fatalf("F12 ok: got %v want 0", v)
	}
	if v := got["E1_cpu_pct"]; v != 43.2 {
		t.Fatalf("E1 cpu: got %v want 43.2", v)
	}
}

// TestCooldown：冷却期内不重复新建告警。
func TestCooldown(t *testing.T) {
	db := alertTestDB(t)
	e := resetEngine(db, nil)
	db.Create(&models.WADeviceState{DeviceID: "dev1", TenantOrgID: "default", BootID: "b1", LastSeen: time.Now()})
	rule := models.WAAlertRule{
		RuleID: "t_cool", Name: "冷却测试", Enabled: true, EvalType: "point",
		MetricID: "E1_cpu_pct", ScopeType: "all", Op: ">", Threshold: 90,
		ForCycles: 1, Severity: "warning", CooldownSec: 3600, CreatedBy: "test",
	}
	if err := db.Create(&rule).Error; err != nil {
		t.Fatalf("create rule: %v", err)
	}
	invalidateRulesCache()
	e.OnBatch("dev1", "default", kpiBatch("E1", `{"cpu_usage_permille":950}`))
	if n := firingCount(t, db, "t_cool"); n != 1 {
		t.Fatalf("expected 1 firing, got %d", n)
	}
	e.resolveFiring("t_cool", "dev1", "manual")
	e.OnBatch("dev1", "default", kpiBatch("E1", `{"cpu_usage_permille":950}`))
	// 冷却期内：不应新建
	var total int64
	db.Model(&models.WAAlert{}).Where("rule_id = ?", "t_cool").Count(&total)
	if total != 1 {
		t.Fatalf("expected 1 alert within cooldown, got %d", total)
	}
}

// TestSilenceWindow：静默窗口内不产生告警。
func TestSilenceWindow(t *testing.T) {
	db := alertTestDB(t)
	e := resetEngine(db, nil)
	db.Create(&models.WADeviceState{DeviceID: "dev1", TenantOrgID: "default", BootID: "b1", LastSeen: time.Now()})
	silence := json.RawMessage(`["00:00-23:59"]`)
	db.Create(&models.WAAlertRule{
		RuleID: "t_silence", Name: "静默测试", Enabled: true, EvalType: "point",
		MetricID: "E1_cpu_pct", ScopeType: "all", Op: ">", Threshold: 90,
		ForCycles: 1, Severity: "warning", CooldownSec: 60,
		Notify: datatypesJSON(silence), SilenceWindows: datatypesJSON(silence), CreatedBy: "test",
	})
	invalidateRulesCache()
	e.OnBatch("dev1", "default", kpiBatch("E1", `{"cpu_usage_permille":950}`))
	if n := firingCount(t, db, "t_silence"); n != 0 {
		t.Fatalf("expected no alert in silence window, got %d", n)
	}
}

// TestOfflineRule：last_seen 超时触发 wa_offline；恢复在线自动 resolve；三色派生。
func TestOfflineRuleAndColor(t *testing.T) {
	db := alertTestDB(t)
	e := resetEngine(db, nil)
	stale := time.Now().Add(-10 * time.Minute)
	db.Create(&models.WADeviceState{DeviceID: "dev1", TenantOrgID: "default", BootID: "b1",
		LastSeen: stale, HealthColor: "green"})
	db.Create(&models.WADeviceState{DeviceID: "dev2", TenantOrgID: "default", BootID: "b1",
		LastSeen: time.Now(), HealthColor: "green"})

	e.evalOfflineRules(time.Now())
	if n := firingCount(t, db, "wa_offline"); n != 1 {
		t.Fatalf("expected 1 offline firing, got %d", n)
	}
	var color string
	db.Model(&models.WADeviceState{}).Where("device_id = ?", "dev1").Pluck("health_color", &color)
	if color != "red" {
		t.Fatalf("expected red color, got %s", color)
	}
	// dev1 恢复上报 → resolve
	db.Model(&models.WADeviceState{}).Where("device_id = ?", "dev1").
		Update("last_seen", time.Now())
	e.evalOfflineRules(time.Now())
	if n := firingCount(t, db, "wa_offline"); n != 0 {
		t.Fatalf("expected offline resolved, got %d firing", n)
	}
}

// TestEventRule：boot 事件触发 wa_boot。
func TestEventRule(t *testing.T) {
	db := alertTestDB(t)
	e := resetEngine(db, nil)
	env := &batchEnvelope{BootID: "b2", Type: "event", Seq: 1, Key: "boot|start",
		TSDevice: time.Now().UnixMilli(), Payload: json.RawMessage(`{}`)}
	e.OnBatch("dev1", "default", env)
	if n := firingCount(t, db, "wa_boot"); n != 1 {
		t.Fatalf("expected boot alert, got %d", n)
	}
}

// TestSeedIdempotent：重复播种不产生重复规则/指标。
func TestSeedIdempotent(t *testing.T) {
	db := alertTestDB(t)
	resetEngine(db, nil)
	if err := seedAlertDefaults(db); err != nil {
		t.Fatalf("re-seed: %v", err)
	}
	var rules, metrics int64
	db.Model(&models.WAAlertRule{}).Count(&rules)
	db.Model(&models.WAMetricRegistry{}).Count(&metrics)
	if rules != 12 {
		t.Fatalf("expected 12 rules, got %d", rules)
	}
	if metrics != 10 {
		t.Fatalf("expected 10 registry metrics, got %d", metrics)
	}
}
