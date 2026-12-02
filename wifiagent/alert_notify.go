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
	"net/http"
	"strings"
	"time"

	"frps_helper/internal/metrics"
	"frps_helper/models"
	"frps_helper/pkg/logger"
)

// notifyHTTPTimeout 单渠道通知超时。
const notifyHTTPTimeout = 5 * time.Second

// dispatchAlertWebhook 向 webhook 渠道 POST 告警通知（供真实通知与测试发送共用）。
// 飞书/钉钉/企业微信机器人有专属消息格式，按 URL 特征自动包装；自建系统收到原始告警 JSON。
func dispatchAlertWebhook(url string, payload interface{}) error {
	body, err := json.Marshal(wrapWebhookPayload(url, payload))
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: notifyHTTPTimeout}
	resp, err := client.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook http %d", resp.StatusCode)
	}
	return nil
}

// wrapWebhookPayload 按接收端类型包装消息体（URL 特征识别机器人厂商）。
func wrapWebhookPayload(url string, payload interface{}) interface{} {
	text := alertText(payload)
	switch {
	case strings.Contains(url, "open.feishu.cn"):
		return map[string]interface{}{"msg_type": "text", "content": map[string]string{"text": text}}
	case strings.Contains(url, "oapi.dingtalk.com"):
		return map[string]interface{}{"msgtype": "text", "text": map[string]string{"content": text}}
	case strings.Contains(url, "qyapi.weixin.qq.com"):
		return map[string]interface{}{"msgtype": "text", "text": map[string]string{"content": text}}
	}
	return payload
}

// alertText 由告警 payload 生成纯文本摘要（飞书/钉钉/企微 text 消息使用）。
func alertText(payload interface{}) string {
	m, ok := payload.(map[string]interface{})
	if !ok {
		b, _ := json.Marshal(payload)
		return string(b)
	}
	get := func(k string) string {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok {
				return s
			}
			b, _ := json.Marshal(v)
			return string(b)
		}
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[Monkfish 告警 %s]", strings.ToUpper(get("level")))
	if name := get("rule_name"); name != "" {
		fmt.Fprintf(&b, " %s", name)
	}
	if dev := get("device_id"); dev != "" {
		fmt.Fprintf(&b, "\n设备：%s", dev)
	}
	if mid := get("metric_id"); mid != "" {
		fmt.Fprintf(&b, "\n指标：%s 当前 %s，条件 %s %s", mid, get("value"), get("op"), get("threshold"))
	}
	if fired := get("fired_at"); fired != "" {
		fmt.Fprintf(&b, "\n时间：%s", fired)
	}
	return b.String()
}

// buildAlertPayload 构造通知 JSON（三色 level 供下游渲染）。
func buildAlertPayload(alert *models.WAAlert, ruleName string) map[string]interface{} {
	level := "yellow"
	if alert.Severity == "critical" {
		level = "red"
	} else if alert.Severity == "info" {
		level = "green"
	}
	ctx := map[string]interface{}{}
	if len(alert.Context) > 0 {
		_ = json.Unmarshal(alert.Context, &ctx)
	}
	return map[string]interface{}{
		"alert_id":  alert.AlertID,
		"rule_id":   alert.RuleID,
		"rule_name": ruleName,
		"device_id": alert.DeviceID,
		"level":     level,
		"severity":  alert.Severity,
		"metric_id": alert.MetricID,
		"value":     alert.MetricValue,
		"threshold": alert.Threshold,
		"op":        alert.Op,
		"fired_at":  alert.FiredAt.Format(time.RFC3339),
		"context":   ctx,
	}
}

// dispatchNotify 按规则渠道分发通知：inbox=告警行本身（站内），webhook=POST 配置地址。
// 结果回写 NotifiedAt / NotifyError；失败由 worker retryNotify 重试。
func dispatchNotify(alert *models.WAAlert, r ruleSnap, webhooks []string) {
	channels := r.Notify
	if len(channels) == 0 {
		channels = []string{"inbox"}
	}
	var errs []string
	notified := false

	for _, ch := range channels {
		switch ch {
		case "inbox":
			notified = true
			metrics.WANotifyTotal.WithLabelValues("inbox", "ok").Inc()
		case "webhook":
			if len(webhooks) == 0 {
				continue
			}
			payload := buildAlertPayload(alert, r.Name)
			var failures []string
			for _, url := range webhooks {
				if err := dispatchAlertWebhook(url, payload); err != nil {
					failures = append(failures, fmt.Sprintf("%s: %v", url, err))
					metrics.WANotifyTotal.WithLabelValues("webhook", "failed").Inc()
				} else {
					metrics.WANotifyTotal.WithLabelValues("webhook", "ok").Inc()
				}
			}
			if len(failures) == 0 {
				notified = true
			} else {
				errs = append(errs, failures...)
			}
		}
	}

	updates := map[string]interface{}{}
	if notified {
		now := time.Now()
		updates["notified_at"] = now
		updates["notify_error"] = ""
	} else if len(errs) > 0 {
		msg := strings.Join(errs, "; ")
		if len(msg) > 500 {
			msg = msg[:500]
		}
		updates["notify_error"] = msg
	} else {
		// 无可用渠道配置：记录但不无限重试
		updates["notify_error"] = "no notify channel configured"
		updates["notified_at"] = time.Now()
	}
	if err := Eng.db.Model(&models.WAAlert{}).Where("id = ?", alert.ID).Updates(updates).Error; err != nil {
		logger.Warnf("[WA ALERT] update notify state failed alert=%s: %v", alert.AlertID, err)
	}
	if len(errs) > 0 {
		logger.Warnf("[WA ALERT] notify failed alert=%s: %s", alert.AlertID, strings.Join(errs, "; "))
	}
}
