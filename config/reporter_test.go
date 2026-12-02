// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Monkfish

package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadReporterConfigMissing(t *testing.T) {
	cfg, err := LoadReporterConfig(filepath.Join(t.TempDir(), "report.yaml"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg != nil {
		t.Fatalf("cfg = %+v, want nil (disabled)", cfg)
	}
}

func TestLoadReporterConfigDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.yaml")
	body := "enabled: true\nbase_url: \"http://127.0.0.1:8081/\"\ntoken: \" tk \"\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := LoadReporterConfig(path)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg == nil || !cfg.Enabled {
		t.Fatalf("cfg = %+v, want enabled", cfg)
	}
	if cfg.BaseURL != "http://127.0.0.1:8081" {
		t.Fatalf("base_url = %q", cfg.BaseURL)
	}
	if cfg.Token != "tk" {
		t.Fatalf("token = %q", cfg.Token)
	}
	if cfg.ReportIntervalVal() != 60*time.Second {
		t.Fatalf("report interval = %v", cfg.ReportIntervalVal())
	}
	if cfg.BatchIntervalVal() != 200*time.Millisecond {
		t.Fatalf("batch interval = %v", cfg.BatchIntervalVal())
	}
	if cfg.MaxAttempts != 50 {
		t.Fatalf("max attempts = %d", cfg.MaxAttempts)
	}
}
