// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Monkfish

package report

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"

	"frps_helper/config"
	"frps_helper/models"
)

func newTestReporter(t *testing.T) (*Reporter, *gorm.DB) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "report.db")), &gorm.Config{})
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	if err := db.AutoMigrate(&models.DeviceReportEvent{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("get sql db: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	cfg := &config.ReporterConfig{
		Enabled:         true,
		BaseURL:         "http://127.0.0.1:8081",
		ReportInterval:  60,
		BatchIntervalMS: 200,
		MaxAttempts:     50,
	}
	return New(db, cfg), db
}

func testDevice(now time.Time) *models.Device {
	start := now.Add(-10 * time.Minute)
	hb := now.Add(-time.Minute)
	return &models.Device{
		DeviceID:         "dev-1",
		TenantOrgID:      "tenant-1",
		DeviceName:       "门店-001",
		Model:            "AC-100",
		Vendor:           "frpc",
		Version:          "1.2.3",
		MACAddress:       "AA:BB:CC:DD:EE:FF",
		ExtIPAddress:     "203.0.113.10",
		LanIP:            "192.168.1.1",
		SessionID:        "sess-1",
		Class:            2,
		AssignmentStatus: "assigned",
		Group:            "store-1",
		Tags:             "wifi,branch",
		AdditionalData:   []byte(`{"cpu_temp":45.5,"mem_total":100,"source":"frpc","reported_at":"x"}`),
		OnlineSince:      &start,
		LastHeartbeat:    &hb,
	}
}

func TestEnqueueUpdateThrottleAndStop(t *testing.T) {
	r, db := newTestReporter(t)
	now := time.Now()
	dev := testDevice(now)

	r.EnqueueUpdate(dev, now)
	r.EnqueueUpdate(dev, now.Add(30*time.Second)) // 节流内，丢弃
	var count int64
	db.Model(&models.DeviceReportEvent{}).Count(&count)
	if count != 1 {
		t.Fatalf("throttled update count = %d, want 1", count)
	}

	r.EnqueueUpdate(dev, now.Add(61*time.Second)) // 超过间隔，入队
	db.Model(&models.DeviceReportEvent{}).Count(&count)
	if count != 2 {
		t.Fatalf("update after interval count = %d, want 2", count)
	}

	r.EnqueueStop(dev, now.Add(70*time.Second)) // stop 不受节流
	db.Model(&models.DeviceReportEvent{}).Count(&count)
	if count != 3 {
		t.Fatalf("stop count = %d, want 3", count)
	}

	// stop 清理节流记录后，下一次 update 立即入队
	r.EnqueueUpdate(dev, now.Add(71*time.Second))
	db.Model(&models.DeviceReportEvent{}).Count(&count)
	if count != 4 {
		t.Fatalf("update after stop count = %d, want 4", count)
	}
}

func TestPayloadMapping(t *testing.T) {
	r, db := newTestReporter(t)
	now := time.Unix(1764892860, 0)
	dev := testDevice(now)

	r.EnqueueUpdate(dev, now)
	r.EnqueueStop(dev, now.Add(time.Minute))

	var events []models.DeviceReportEvent
	if err := db.Order("id ASC").Find(&events).Error; err != nil {
		t.Fatalf("query events: %v", err)
	}
	if len(events) != 2 {
		t.Fatalf("events = %d, want 2", len(events))
	}

	var up payload
	if err := json.Unmarshal([]byte(events[0].Payload), &up); err != nil {
		t.Fatalf("unmarshal update: %v", err)
	}
	if up.DeviceID != "dev-1" || up.Class != ClassFrpsHelper || up.TenantID != "tenant-1" {
		t.Fatalf("common fields wrong: %+v", up)
	}
	if up.Event != eventUpdate || up.Uptime != now.Unix() {
		t.Fatalf("event/uptime wrong: event=%s uptime=%d", up.Event, up.Uptime)
	}
	if got, ok := up.Extension["device_model_class"].(float64); !ok || got != 2 {
		t.Fatalf("device_model_class = %v, want 2", up.Extension["device_model_class"])
	}
	if got := up.Extension["cpu_temp"]; got != 45.5 {
		t.Fatalf("cpu_temp = %v, want 45.5", got)
	}
	if _, ok := up.Extension["source"]; ok {
		t.Fatal("additional_data 中的非白名单字段不应透传")
	}
	if _, ok := up.Extension["password"]; ok {
		t.Fatal("extension 不应包含敏感字段")
	}
	if got, ok := up.Extension["online_seconds"].(float64); !ok || got != 600 {
		t.Fatalf("online_seconds = %v, want 600", up.Extension["online_seconds"])
	}

	var stop payload
	if err := json.Unmarshal([]byte(events[1].Payload), &stop); err != nil {
		t.Fatalf("unmarshal stop: %v", err)
	}
	if stop.Event != eventStop {
		t.Fatalf("stop event = %s", stop.Event)
	}
	if stop.Extension["device_name"] != "门店-001" {
		t.Fatalf("stop extension missing device_name: %v", stop.Extension)
	}
}

func TestRetryDelay(t *testing.T) {
	cases := map[int]time.Duration{
		1: 5 * time.Second,
		2: 30 * time.Second,
		3: 5 * time.Minute,
		9: 5 * time.Minute,
	}
	for attempts, want := range cases {
		if got := retryDelay(attempts); got != want {
			t.Fatalf("retryDelay(%d) = %v, want %v", attempts, got, want)
		}
	}
}
