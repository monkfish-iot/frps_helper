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

// Package report 设备在线上报（class=1，frps_helper → 上报服务）。
//
// 契约：公共主报文 device_id / class / tenant_id / uptime / event + extension。
//   - 只有 update / stop 两类事件；
//   - update 由设备心跳触发并按设备节流；
//   - 事件先持久化到 device_report_queue，失败退避重试；
//   - 上报端点 /api/internal/devices/reports，批量发送。
package report

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"gorm.io/gorm"

	"frps_helper/config"
	"frps_helper/internal/metrics"
	"frps_helper/models"
	"frps_helper/pkg/logger"
)

const (
	// ClassFrpsHelper 设备类型：frps_helper 纳管设备。
	ClassFrpsHelper = 1

	eventUpdate = "update"
	eventStop   = "stop"

	batchSize      = 200
	requestTimeout = 5 * time.Second
)

// payload 公共主报文（与 L2TP class=2 共用契约）。
type payload struct {
	DeviceID  string         `json:"device_id"`
	Class     int            `json:"class"`
	TenantID  string         `json:"tenant_id"`
	Uptime    int64          `json:"uptime"` // 上报时的当前 Unix 时间戳（秒）
	Event     string         `json:"event"`
	Extension map[string]any `json:"extension"`
}

type batchRequest struct {
	SchemaVersion int               `json:"schema_version"`
	Reports       []json.RawMessage `json:"reports"`
}

// Reporter 设备在线上报器。
type Reporter struct {
	db             *gorm.DB
	endpoint       string
	token          string
	reportInterval time.Duration
	batchInterval  time.Duration
	maxAttempts    int
	client         *http.Client

	mu         sync.Mutex
	lastUpdate map[string]time.Time

	stopCh   chan struct{}
	doneCh   chan struct{}
	stopOnce sync.Once
}

// New 创建上报器；调用方需保证配置已启用且 base_url 非空。
func New(db *gorm.DB, cfg *config.ReporterConfig) *Reporter {
	var transport http.RoundTripper = http.DefaultTransport
	if cfg.TLSInsecure {
		transport = &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // 仅用于自签内网端点
		}
	}
	return &Reporter{
		db:             db,
		endpoint:       strings.TrimRight(cfg.BaseURL, "/") + "/api/internal/devices/reports",
		token:          cfg.Token,
		reportInterval: cfg.ReportIntervalVal(),
		batchInterval:  cfg.BatchIntervalVal(),
		maxAttempts:    cfg.MaxAttempts,
		client: &http.Client{
			Timeout:   requestTimeout,
			Transport: transport,
		},
		lastUpdate: make(map[string]time.Time),
		stopCh:     make(chan struct{}),
		doneCh:     make(chan struct{}),
	}
}

// Start 启动批量发送 worker。
func (r *Reporter) Start() {
	go r.run()
}

// Stop 停止 worker（不追发 stop；未发送事件留在队列，下次启动继续）。
func (r *Reporter) Stop() {
	r.stopOnce.Do(func() {
		close(r.stopCh)
		<-r.doneCh
	})
}

// EnqueueUpdate 上报设备心跳（按设备节流）。dev 不能为空。
func (r *Reporter) EnqueueUpdate(dev *models.Device, now time.Time) {
	if dev == nil {
		return
	}
	r.mu.Lock()
	if last, ok := r.lastUpdate[dev.DeviceID]; ok && now.Sub(last) < r.reportInterval {
		r.mu.Unlock()
		return
	}
	r.lastUpdate[dev.DeviceID] = now
	r.mu.Unlock()

	r.enqueue(models.ReportEventUpdate, buildPayload(dev, eventUpdate, now))
}

// EnqueueStop 上报设备超时离线（不节流）。
func (r *Reporter) EnqueueStop(dev *models.Device, now time.Time) {
	if dev == nil {
		return
	}
	r.mu.Lock()
	delete(r.lastUpdate, dev.DeviceID)
	r.mu.Unlock()

	r.enqueue(models.ReportEventStop, buildPayload(dev, eventStop, now))
}

func (r *Reporter) enqueue(eventType string, p *payload) {
	body, err := json.Marshal(p)
	if err != nil {
		logger.Errorf("设备上报序列化失败 device=%s event=%s: %v", p.DeviceID, p.Event, err)
		return
	}
	ev := models.DeviceReportEvent{
		EventType:   eventType,
		Payload:     string(body),
		NextRetryAt: time.Now(),
	}
	if err := r.db.Create(&ev).Error; err != nil {
		logger.Errorf("设备上报入队失败 device=%s event=%s: %v", p.DeviceID, p.Event, err)
		return
	}
	metrics.DeviceReportEnqueued.WithLabelValues(p.Event).Inc()
}

func (r *Reporter) run() {
	ticker := time.NewTicker(r.batchInterval)
	defer func() {
		ticker.Stop()
		close(r.doneCh)
	}()
	for {
		select {
		case <-r.stopCh:
			return
		case <-ticker.C:
			r.flush()
		}
	}
}

func (r *Reporter) flush() {
	var events []models.DeviceReportEvent
	now := time.Now()
	if err := r.db.Where("next_retry_at <= ?", now).
		Order("id ASC").Limit(batchSize).Find(&events).Error; err != nil {
		logger.Errorf("读取设备上报队列失败: %v", err)
		return
	}
	if len(events) == 0 {
		return
	}

	req := batchRequest{SchemaVersion: 1, Reports: make([]json.RawMessage, 0, len(events))}
	valid := make([]models.DeviceReportEvent, 0, len(events))
	for _, ev := range events {
		if !json.Valid([]byte(ev.Payload)) {
			logger.Warnf("丢弃非法设备上报报文 id=%d event=%s", ev.ID, ev.EventType)
			r.db.Delete(&models.DeviceReportEvent{}, ev.ID)
			metrics.DeviceReportDroppedTotal.Inc()
			continue
		}
		req.Reports = append(req.Reports, json.RawMessage(ev.Payload))
		valid = append(valid, ev)
	}
	if len(valid) == 0 {
		return
	}

	if err := r.send(req); err != nil {
		metrics.DeviceReportBatchTotal.WithLabelValues("fail").Inc()
		logger.Warnf("设备上报发送失败（%d 条，将重试）: %v", len(valid), err)
		r.reschedule(valid, now)
		return
	}
	metrics.DeviceReportBatchTotal.WithLabelValues("ok").Inc()

	ids := make([]int64, 0, len(valid))
	for _, ev := range valid {
		ids = append(ids, ev.ID)
	}
	if err := r.db.Delete(&models.DeviceReportEvent{}, ids).Error; err != nil {
		logger.Errorf("删除已发送设备上报失败: %v", err)
	}
}

func (r *Reporter) send(req batchRequest) error {
	body, err := json.Marshal(req)
	if err != nil {
		return err
	}
	httpReq, err := http.NewRequest(http.MethodPost, r.endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if r.token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+r.token)
	}

	resp, err := r.client.Do(httpReq)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("上报服务返回 %d: %s", resp.StatusCode, strings.TrimSpace(string(snippet)))
	}
	return nil
}

func (r *Reporter) reschedule(events []models.DeviceReportEvent, now time.Time) {
	for _, ev := range events {
		attempts := ev.Attempts + 1
		if attempts >= r.maxAttempts {
			r.db.Delete(&models.DeviceReportEvent{}, ev.ID)
			metrics.DeviceReportDroppedTotal.Inc()
			logger.Errorf("设备上报超过最大重试次数，丢弃 id=%d event=%s", ev.ID, ev.EventType)
			continue
		}
		next := now.Add(retryDelay(attempts))
		if err := r.db.Model(&models.DeviceReportEvent{}).Where("id = ?", ev.ID).
			Updates(map[string]any{"attempts": attempts, "next_retry_at": next}).Error; err != nil {
			logger.Errorf("更新设备上报重试时间失败 id=%d: %v", ev.ID, err)
		}
	}
}

func retryDelay(attempts int) time.Duration {
	switch {
	case attempts <= 1:
		return 5 * time.Second
	case attempts == 2:
		return 30 * time.Second
	default:
		return 5 * time.Minute
	}
}

func buildPayload(dev *models.Device, event string, now time.Time) *payload {
	ext := make(map[string]any, 20)
	addString := func(key, val string) {
		if val != "" {
			ext[key] = val
		}
	}
	addString("device_name", dev.DeviceName)
	addString("model", dev.Model)
	addString("vendor", dev.Vendor)
	addString("version", dev.Version)
	addString("mac_address", dev.MACAddress)
	addString("ext_ip_address", dev.ExtIPAddress)
	addString("lan_ip", dev.LanIP)
	addString("session_id", dev.SessionID)
	addString("group", dev.Group)
	addString("tags", dev.Tags)
	addString("assignment_status", dev.AssignmentStatus)
	if dev.Class != 0 {
		ext["device_model_class"] = dev.Class
	}
	if dev.OnlineSince != nil {
		ext["online_since"] = dev.OnlineSince.UTC().Format(time.RFC3339)
		if secs := int64(now.Sub(*dev.OnlineSince).Seconds()); secs >= 0 {
			ext["online_seconds"] = secs
		}
	}
	if dev.LastHeartbeat != nil {
		ext["last_heartbeat"] = dev.LastHeartbeat.UTC().Format(time.RFC3339)
	}
	copyMetrics(ext, dev.AdditionalData)

	return &payload{
		DeviceID:  dev.DeviceID,
		Class:     ClassFrpsHelper,
		TenantID:  dev.TenantOrgID,
		Uptime:    now.Unix(),
		Event:     event,
		Extension: ext,
	}
}

// copyMetrics 从 additional_data 中挑选稳定指标，其余字段不透传。
func copyMetrics(dst map[string]any, raw []byte) {
	if len(raw) == 0 {
		return
	}
	var extra map[string]any
	if err := json.Unmarshal(raw, &extra); err != nil {
		return
	}
	for _, key := range []string{
		"cpu_temp", "mem_total", "mem_free", "disk_total", "disk_free",
		"net_rx_bytes", "net_tx_bytes",
	} {
		if v, ok := extra[key]; ok {
			dst[key] = v
		}
	}
}
