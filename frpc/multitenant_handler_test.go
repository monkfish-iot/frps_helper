package frpc

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"

	"frps_helper/models"
	"frps_helper/pkg/logger"
)

var initTestLogger sync.Once

// ensureTestLogger 初始化包级 logger，避免处理函数直接调用 logger.Infof 时 panic。
func ensureTestLogger() {
	initTestLogger.Do(func() {
		logger.InitLogger(&logger.LogConfig{Level: "error", Output: "stdout"})
	})
}

func newTenantTestServer(t *testing.T, mt bool) *Server {
	t.Helper()
	ensureTestLogger()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "test.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	// Windows 下需显式关闭连接，否则临时目录清理会因文件占用失败。
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := db.AutoMigrate(&models.Device{}); err != nil {
		t.Fatal(err)
	}
	return &Server{db: db, config: Config{MultitenantEnabled: mt}}
}

func seedTenantDevices(t *testing.T, s *Server) {
	t.Helper()
	for _, d := range []models.Device{
		{DeviceID: "d1", TenantOrgID: "tenant-a", Status: "offline"},
		{DeviceID: "d2", TenantOrgID: "tenant-b", Status: "offline"},
	} {
		if err := s.db.Create(&d).Error; err != nil {
			t.Fatal(err)
		}
	}
}

func listTotal(t *testing.T, s *Server, url string) (int, string) {
	t.Helper()
	w := httptest.NewRecorder()
	s.handleListDevices(w, httptest.NewRequest(http.MethodGet, url, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("list status = %d, body=%s", w.Code, w.Body.String())
	}
	var resp struct {
		Body struct {
			Total int `json:"total"`
		} `json:"body"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode list: %v body=%s", err, w.Body.String())
	}
	return resp.Body.Total, w.Body.String()
}

func TestListDevicesTenantFilter(t *testing.T) {
	on := newTenantTestServer(t, true)
	seedTenantDevices(t, on)
	if got, body := listTotal(t, on, "/api/v1/devices?tenant_org_id=tenant-a"); got != 1 {
		t.Fatalf("multitenant on filtered total = %d, want 1, body=%s", got, body)
	}
	if got, body := listTotal(t, on, "/api/v1/devices"); got != 2 {
		t.Fatalf("multitenant on without tenant total = %d, want 2, body=%s", got, body)
	}

	off := newTenantTestServer(t, false)
	seedTenantDevices(t, off)
	if got, body := listTotal(t, off, "/api/v1/devices?tenant_org_id=tenant-a"); got != 2 {
		t.Fatalf("multitenant off must ignore tenant filter, total = %d, want 2, body=%s", got, body)
	}
}

func TestHandleDeviceTenant(t *testing.T) {
	s := newTenantTestServer(t, true)
	seedTenantDevices(t, s)

	body := `{"device_id":"d1","tenant_org_id":"tenant-b"}`
	w := httptest.NewRecorder()
	s.handleDeviceTenant(w, httptest.NewRequest(http.MethodPut, "/api/v1/devices/tenant", strings.NewReader(body)))
	if w.Code != http.StatusOK {
		t.Fatalf("bind status = %d body=%s", w.Code, w.Body.String())
	}
	var dev models.Device
	if err := s.db.Where("device_id = ?", "d1").First(&dev).Error; err != nil {
		t.Fatal(err)
	}
	if dev.TenantOrgID != "tenant-b" {
		t.Fatalf("tenant = %q, want tenant-b", dev.TenantOrgID)
	}

	// 空租户表示解绑回 default。
	w = httptest.NewRecorder()
	s.handleDeviceTenant(w, httptest.NewRequest(http.MethodPut, "/api/v1/devices/tenant", strings.NewReader(`{"device_id":"d1"}`)))
	if w.Code != http.StatusOK {
		t.Fatalf("unbind status = %d body=%s", w.Code, w.Body.String())
	}
	if err := s.db.Where("device_id = ?", "d1").First(&dev).Error; err != nil {
		t.Fatal(err)
	}
	if dev.TenantOrgID != defaultTenantOrgID {
		t.Fatalf("tenant after unbind = %q", dev.TenantOrgID)
	}
}
