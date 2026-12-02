// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Monkfish

package frpc

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"

	"frps_helper/models"
)

type fakeDeviceReporter struct {
	updates int
	stops   int
	last    *models.Device
}

func (f *fakeDeviceReporter) EnqueueUpdate(dev *models.Device, _ time.Time) {
	f.updates++
	f.last = dev
}

func (f *fakeDeviceReporter) EnqueueStop(dev *models.Device, _ time.Time) {
	f.stops++
	f.last = dev
}

func newReportTestServer(t *testing.T) (*Server, *gorm.DB) {
	t.Helper()
	ensureTestLogger()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "device.db")), &gorm.Config{})
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	if err := db.AutoMigrate(&models.Device{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("get sql db: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	return &Server{db: db, config: Config{OfflineTimeout: 60}}, db
}

func TestUpdateDeviceStatusEmitsUpdate(t *testing.T) {
	s, db := newReportTestServer(t)
	now := time.Now()
	dev := models.Device{
		DeviceID:      "dev-1",
		TenantOrgID:   "tenant-1",
		DeviceName:    "device-1",
		Status:        "online",
		LastHeartbeat: &now,
	}
	if err := db.Create(&dev).Error; err != nil {
		t.Fatalf("create device: %v", err)
	}
	rep := &fakeDeviceReporter{}
	s.SetDeviceReporter(rep)

	if err := s.updateDeviceStatus("dev-1", statusRequest{}); err != nil {
		t.Fatalf("updateDeviceStatus: %v", err)
	}
	if rep.updates != 1 {
		t.Fatalf("updates = %d, want 1", rep.updates)
	}
	if rep.last == nil || rep.last.TenantOrgID != "tenant-1" {
		t.Fatalf("reporter got wrong device: %+v", rep.last)
	}
}

func TestMarkOfflineEmitsStopOnce(t *testing.T) {
	s, db := newReportTestServer(t)
	old := time.Now().Add(-2 * time.Hour)
	dev := models.Device{
		DeviceID:      "dev-2",
		TenantOrgID:   "tenant-1",
		DeviceName:    "device-2",
		Status:        "online",
		LastHeartbeat: &old,
	}
	if err := db.Create(&dev).Error; err != nil {
		t.Fatalf("create device: %v", err)
	}
	rep := &fakeDeviceReporter{}
	s.SetDeviceReporter(rep)

	s.markOfflineDevices()
	if rep.stops != 1 {
		t.Fatalf("stops = %d, want 1", rep.stops)
	}
	if rep.last == nil || rep.last.DeviceID != "dev-2" {
		t.Fatalf("reporter got wrong device: %+v", rep.last)
	}

	var got models.Device
	if err := db.Where("device_id = ?", "dev-2").First(&got).Error; err != nil {
		t.Fatalf("query device: %v", err)
	}
	if got.Status != "offline" {
		t.Fatalf("status = %s, want offline", got.Status)
	}

	// 已离线设备不再重复上报 stop
	s.markOfflineDevices()
	if rep.stops != 1 {
		t.Fatalf("stops after second sweep = %d, want 1", rep.stops)
	}
}
