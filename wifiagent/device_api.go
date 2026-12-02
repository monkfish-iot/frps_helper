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
	"errors"
	"io"
	"net/http"
	"strings"

	"gorm.io/gorm"

	"frps_helper/internal/metrics"
	"frps_helper/pkg/logger"
)

type deviceConfigResponse struct {
	Version string          `json:"version"`
	Content json.RawMessage `json:"content"`
}

type gapRequest struct {
	DeviceID string `json:"device_id"`
	BootID   string `json:"boot_id"`
	FromSeq  uint64 `json:"from_seq"`
	ToSeq    uint64 `json:"to_seq"`
}

// handleConfig 设备配置拉取：GET /api/wifiagent/v1/config。
func (h *Handler) handleConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, -1005, "method not allowed", nil)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, -1000, "read body", nil)
		return
	}
	dev, err := h.auth.Authenticate(r, body)
	if err != nil {
		h.logAuthFailure(err)
		writeJSON(w, http.StatusUnauthorized, -1001, "unauthorized", nil)
		return
	}
	tenant := dev.TenantOrgID
	if tenant == "" {
		tenant = "default"
	}
	cfg, err := findActiveConfig(h.db, tenant, dev.DeviceID)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			writeJSON(w, http.StatusNotFound, -1404, "no config", nil)
			return
		}
		logger.Errorf("wifiagent config query failed device=%s: %v", dev.DeviceID, err)
		writeJSON(w, http.StatusInternalServerError, -1500, "query failed", nil)
		return
	}
	etag := `"` + cfg.Version + `"`
	w.Header().Set("ETag", etag)
	current := strings.TrimSpace(r.URL.Query().Get("current"))
	if current == cfg.Version || etagMatch(r, cfg.Version) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	writeJSON(w, http.StatusOK, 0, "ok", deviceConfigResponse{
		Version: cfg.Version,
		Content: json.RawMessage(cfg.Content),
	})
}

// handleGap 设备报告缺口：POST /api/wifiagent/v1/gap，返回 resync。
func (h *Handler) handleGap(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, -1005, "method not allowed", nil)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, -1000, "read body", nil)
		return
	}
	dev, err := h.auth.Authenticate(r, body)
	if err != nil {
		h.logAuthFailure(err)
		writeJSON(w, http.StatusUnauthorized, -1001, "unauthorized", nil)
		return
	}
	var req gapRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, -1002, "bad json", nil)
		return
	}
	if req.BootID == "" || req.FromSeq == 0 || req.ToSeq < req.FromSeq {
		writeJSON(w, http.StatusBadRequest, -1002, "seq invalid", nil)
		return
	}
	if req.DeviceID != "" && req.DeviceID != dev.DeviceID {
		writeJSON(w, http.StatusBadRequest, -1002, "device mismatch", nil)
		return
	}
	if err := recordGap(h.db, dev.DeviceID, req.BootID, req.FromSeq, req.ToSeq); err != nil {
		logger.Errorf("wifiagent gap record failed device=%s: %v", dev.DeviceID, err)
		writeJSON(w, http.StatusInternalServerError, -1500, "gap record failed", nil)
		return
	}
	writeJSON(w, http.StatusAccepted, 0, "ok", map[string]string{"mode": "resync"})
}

func (h *Handler) logAuthFailure(err error) {
	reason := "unknown"
	var ae *AuthError
	if errors.As(err, &ae) {
		reason = ae.Reason
	}
	metrics.WAAuthFailTotal.WithLabelValues(reason).Inc()
	logger.Warnf("wifiagent auth failed: %v", err)
}
