package frpc

import (
	"testing"

	"frps_helper/models"
)

func TestBuildRadiusJoinUpdates_NewDevice(t *testing.T) {
	s := &Server{}
	s.config.RadiusAuthEnabled = true
	s.config.RadiusAcctEnabled = true
	s.config.RadiusAdvertisedServer = "192.0.2.1"
	s.config.RadiusAdvertisedAuthPort = 8812
	s.config.RadiusAdvertisedAcctPort = 8813

	cur := &models.Device{}
	u, err := s.buildRadiusJoinUpdates(cur)
	if err != nil {
		t.Fatal(err)
	}
	if u["rad_auth_server"] != "192.0.2.1" {
		t.Fatalf("rad_auth_server=%v", u["rad_auth_server"])
	}
	if u["rad_acct_server"] != "192.0.2.1" {
		t.Fatalf("rad_acct_server=%v", u["rad_acct_server"])
	}
	if u["rad_auth_port"] != 8812 {
		t.Fatalf("rad_auth_port=%v", u["rad_auth_port"])
	}
	if u["rad_acct_port"] != 8813 {
		t.Fatalf("rad_acct_port=%v", u["rad_acct_port"])
	}
	if u["rad_nas_ip"] != "192.0.2.1" {
		t.Fatalf("rad_nas_ip=%v", u["rad_nas_ip"])
	}
	if u["rad_auth_secret"] == "" || u["rad_acct_secret"] == "" {
		t.Fatal("secrets should be generated")
	}
}

func TestBuildRadiusJoinUpdates_SameConfigNoUpdate(t *testing.T) {
	s := &Server{}
	s.config.RadiusAuthEnabled = true
	s.config.RadiusAcctEnabled = true
	s.config.RadiusAdvertisedServer = "192.0.2.1"
	s.config.RadiusAdvertisedAuthPort = 8812
	s.config.RadiusAdvertisedAcctPort = 8813

	cur := &models.Device{
		RadAuthServer: "192.0.2.1",
		RadAuthPort:   8812,
		RadAcctServer: "192.0.2.1",
		RadAcctPort:   8813,
		RadNasIP:      "192.0.2.1",
		RadAuthSecret: "existing-secret",
		RadAcctSecret: "existing-acct-secret",
	}
	u, err := s.buildRadiusJoinUpdates(cur)
	if err != nil {
		t.Fatal(err)
	}
	if len(u) != 0 {
		t.Fatalf("expected no updates, got %v", u)
	}
}

func TestBuildRadiusJoinUpdates_ConfigChanged(t *testing.T) {
	s := &Server{}
	s.config.RadiusAuthEnabled = true
	s.config.RadiusAcctEnabled = true
	s.config.RadiusAdvertisedServer = "192.0.2.1"
	s.config.RadiusAdvertisedAuthPort = 8812
	s.config.RadiusAdvertisedAcctPort = 8813

	cur := &models.Device{
		RadAuthServer: "127.0.0.1",
		RadAuthPort:   1812,
		RadAcctServer: "127.0.0.1",
		RadAcctPort:   1813,
		RadNasIP:      "127.0.0.1",
		RadAuthSecret: "existing-secret",
		RadAcctSecret: "existing-acct-secret",
	}
	u, err := s.buildRadiusJoinUpdates(cur)
	if err != nil {
		t.Fatal(err)
	}
	if u["rad_auth_server"] != "192.0.2.1" {
		t.Fatalf("rad_auth_server=%v", u["rad_auth_server"])
	}
	if u["rad_acct_server"] != "192.0.2.1" {
		t.Fatalf("rad_acct_server=%v", u["rad_acct_server"])
	}
	if u["rad_auth_port"] != 8812 {
		t.Fatalf("rad_auth_port=%v", u["rad_auth_port"])
	}
	if u["rad_acct_port"] != 8813 {
		t.Fatalf("rad_acct_port=%v", u["rad_acct_port"])
	}
	if u["rad_nas_ip"] != "192.0.2.1" {
		t.Fatalf("rad_nas_ip=%v", u["rad_nas_ip"])
	}
	// secret 不应被覆盖
	if _, ok := u["rad_auth_secret"]; ok {
		t.Fatal("rad_auth_secret should not be overwritten")
	}
	if _, ok := u["rad_acct_secret"]; ok {
		t.Fatal("rad_acct_secret should not be overwritten")
	}
}

func TestBuildRadiusJoinUpdates_EmptyServerKeepsOld(t *testing.T) {
	s := &Server{}
	s.config.RadiusAuthEnabled = true
	s.config.RadiusAcctEnabled = true
	s.config.RadiusAdvertisedServer = "" // 未配置宣告地址
	s.config.RadiusAdvertisedAuthPort = 8812
	s.config.RadiusAdvertisedAcctPort = 8813

	cur := &models.Device{
		RadAuthServer: "192.0.2.1",
		RadAuthPort:   8812,
		RadAcctServer: "192.0.2.1",
		RadAcctPort:   8813,
		RadNasIP:      "192.0.2.1",
	}
	u, err := s.buildRadiusJoinUpdates(cur)
	if err != nil {
		t.Fatal(err)
	}
	// 宣告地址为空时，不应把已有地址刷成空
	if _, ok := u["rad_auth_server"]; ok {
		t.Fatal("rad_auth_server should not be updated when advertised server is empty")
	}
	if _, ok := u["rad_nas_ip"]; ok {
		t.Fatal("rad_nas_ip should not be updated when advertised server is empty")
	}
}
