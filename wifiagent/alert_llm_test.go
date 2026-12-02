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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"frps_helper/models"
)

// llmTestConfig 返回指向 httptest 服务器的 LLM 配置。
func llmTestConfig(url string) LLMConfig {
	return LLMConfig{
		Enabled: true, APIURL: url + "/v1/chat/completions", APIKey: "sk-test",
		Model: "test-model", TimeoutSec: 5, MaxTokens: 64, Temperature: 0.1,
		MaxDailyCalls: 10, Trigger: "warning",
	}
}

// fakeLLM 启动一个 OpenAI 兼容假服务，记录收到的请求体并返回固定回答。
func fakeLLM(t *testing.T) (*httptest.Server, *[]chatRequest) {
	t.Helper()
	var got []chatRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req chatRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		got = append(got, req)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"结论：CPU 过高。建议检查进程。"}}]}`)
	}))
	t.Cleanup(srv.Close)
	return srv, &got
}

func llmTriggerCases() []struct {
	trigger  string
	severity string
	want     bool
} {
	return []struct {
		trigger  string
		severity string
		want     bool
	}{
		{"warning", "warning", true},
		{"warning", "critical", false},
		{"critical", "critical", true},
		{"critical", "warning", false},
		{"all", "info", true},
		{"all", "warning", true},
	}
}

func TestLLMEnabledFor(t *testing.T) {
	e := &engine{cfg: AlertConfig{LLM: LLMConfig{Enabled: true, APIURL: "http://x", Model: "m"}}}
	for _, tc := range llmTriggerCases() {
		e.cfg.LLM.Trigger = tc.trigger
		if got := e.llmEnabledFor(tc.severity); got != tc.want {
			t.Fatalf("trigger=%s severity=%s: got %v want %v", tc.trigger, tc.severity, got, tc.want)
		}
	}
	// 未启用/缺配置 → 永不触发
	e.cfg.LLM = LLMConfig{Enabled: true, Model: "m"}
	if e.llmEnabledFor("warning") {
		t.Fatal("missing api_url should disable LLM")
	}
	e.cfg.LLM = LLMConfig{Enabled: false, APIURL: "http://x", Model: "m"}
	if e.llmEnabledFor("warning") {
		t.Fatal("disabled should never trigger")
	}
}

func TestLLMDailyCap(t *testing.T) {
	llmMu.Lock()
	llmDay, llmCalls = "", 0
	llmMu.Unlock()
	if !llmAllowCall(2) || !llmAllowCall(2) {
		t.Fatal("first two calls should pass")
	}
	if llmAllowCall(2) {
		t.Fatal("third call should be capped")
	}
	// 0=不限
	if !llmAllowCall(0) {
		t.Fatal("max<=0 means unlimited")
	}
}

func TestLLMPromptContent(t *testing.T) {
	cfg := LLMConfig{PromptExtra: "本地机房基线：CPU 80% 为警戒"}
	now := time.Now()
	a := &models.WAAlert{
		AlertID: "a1", RuleID: "wa_cpu_high", DeviceID: "dev-001", Severity: "warning",
		MetricID: "E1_cpu_pct", MetricValue: 95.5, Threshold: 90, Op: ">", FiredAt: now,
	}
	r := ruleSnap{RuleID: "wa_cpu_high", Name: "CPU 持续过高", MetricID: "E1_cpu_pct", Op: ">", Threshold: 90, ForCycles: 5}
	pts := []models.WAMetricPoint{
		{DeviceID: "dev-001", MetricID: "E1_cpu_pct", TS: now.Unix() - 120, Value: 91.0},
		{DeviceID: "dev-001", MetricID: "E1_cpu_pct", TS: now.Unix() - 60, Value: 93.2},
	}
	system, user := buildLLMPrompt(cfg, a, r, pts)
	for _, kw := range []string{"运维分析助手", "本地机房基线", "wa_cpu_high", "dev-001", "E1_cpu_pct", "95.50", "90.00", "91.00", "93.20"} {
		if !strings.Contains(system+user, kw) {
			t.Fatalf("prompt missing %q\nsystem=%s\nuser=%s", kw, system, user)
		}
	}
}

func TestDispatchLLMSuccess(t *testing.T) {
	db := alertTestDB(t)
	e := resetEngine(db, nil)
	srv, got := fakeLLM(t)
	e.cfg.LLM = llmTestConfig(srv.URL)

	a := &models.WAAlert{
		AlertID: "llmok1", RuleID: "wa_cpu_high", DeviceID: "dev-001", Severity: "warning",
		MetricID: "E1_cpu_pct", MetricValue: 95.5, Threshold: 90, Op: ">", State: "firing", FiredAt: time.Now(),
	}
	if err := db.Create(a).Error; err != nil {
		t.Fatalf("create alert: %v", err)
	}
	e.dispatchLLM(a, e.ruleSnapFor(a.RuleID))

	var out models.WAAlert
	db.Where("alert_id = ?", "llmok1").First(&out)
	if out.LLMStatus != "ok" {
		t.Fatalf("llm_status = %q, want ok", out.LLMStatus)
	}
	if out.LLMAttempts != 1 {
		t.Fatalf("llm_attempts = %d, want 1", out.LLMAttempts)
	}
	if out.LLMAnalysis == "" || out.LLMAnalyzedAt == nil {
		t.Fatalf("analysis/at analyzed_at missing: %q", out.LLMAnalysis)
	}
	if len(*got) != 1 || (*got)[0].Model != "test-model" {
		t.Fatalf("chat request not recorded correctly: %+v", *got)
	}
}

func TestDispatchLLMFailureAndRetryCap(t *testing.T) {
	db := alertTestDB(t)
	e := resetEngine(db, nil)
	e.cfg.LLM = llmTestConfig("http://127.0.0.1:1") // 不可达端口

	a := &models.WAAlert{
		AlertID: "llmfail1", RuleID: "wa_cpu_high", DeviceID: "dev-001", Severity: "warning",
		MetricID: "E1_cpu_pct", MetricValue: 95.5, Threshold: 90, Op: ">", State: "firing", FiredAt: time.Now(),
	}
	db.Create(a)
	e.dispatchLLM(a, e.ruleSnapFor(a.RuleID))
	var out models.WAAlert
	db.Where("alert_id = ?", "llmfail1").First(&out)
	if out.LLMStatus != "failed" {
		t.Fatalf("llm_status = %q, want failed", out.LLMStatus)
	}

	// attempts 达上限后不再派发
	db.Model(&models.WAAlert{}).Where("alert_id = ?", "llmfail1").
		Update("llm_attempts", llmAttemptMax)
	e.dispatchLLM(a, e.ruleSnapFor(a.RuleID))
	db.Where("alert_id = ?", "llmfail1").First(&out)
	if out.LLMAttempts != llmAttemptMax {
		t.Fatalf("attempts incremented beyond cap: %d", out.LLMAttempts)
	}
}

func TestRetryLLM(t *testing.T) {
	db := alertTestDB(t)
	e := resetEngine(db, nil)
	srv, got := fakeLLM(t)
	e.cfg.LLM = llmTestConfig(srv.URL)

	a := &models.WAAlert{
		AlertID: "llmretry1", RuleID: "wa_cpu_high", DeviceID: "dev-001", Severity: "warning",
		MetricID: "E1_cpu_pct", MetricValue: 95.5, Threshold: 90, Op: ">",
		State: "firing", FiredAt: time.Now(), LLMStatus: "failed", LLMAttempts: 1,
	}
	db.Create(a)
	e.retryLLM()
	// goroutine 异步：轮询等待落库
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		var out models.WAAlert
		db.Where("alert_id = ?", "llmretry1").First(&out)
		if out.LLMStatus == "ok" {
			if len(*got) != 1 {
				t.Fatalf("expected 1 llm call, got %d", len(*got))
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("retryLLM did not complete analysis in time")
}
