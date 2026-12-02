package frpc

import (
	"testing"

	"frps_helper/models"
)

func TestRequestTenant(t *testing.T) {
	off := &Server{}
	if got := off.requestTenant("tenant-a"); got != defaultTenantOrgID {
		t.Fatalf("switch off should force default, got %q", got)
	}

	on := &Server{}
	on.config.MultitenantEnabled = true
	if got := on.requestTenant(""); got != defaultTenantOrgID {
		t.Fatalf("empty tenant should fall back to default, got %q", got)
	}
	if got := on.requestTenant("  tenant-a  "); got != "tenant-a" {
		t.Fatalf("explicit tenant should be trimmed, got %q", got)
	}
}

func TestTenantMismatch(t *testing.T) {
	dev := &models.Device{TenantOrgID: "tenant-a"}

	off := &Server{}
	if off.tenantMismatch(dev, "tenant-b") {
		t.Fatal("switch off must not enforce tenant")
	}

	on := &Server{}
	on.config.MultitenantEnabled = true
	if on.tenantMismatch(dev, "") {
		t.Fatal("empty tenant must not enforce")
	}
	if on.tenantMismatch(dev, "tenant-a") {
		t.Fatal("same tenant must match")
	}
	if !on.tenantMismatch(dev, "tenant-b") {
		t.Fatal("different tenant must be treated as not found")
	}
}
