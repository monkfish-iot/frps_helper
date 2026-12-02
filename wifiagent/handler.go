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

// Package wifiagent 提供 wifiagent 设备接入面（批次上报 / 验签 / 幂等落库）。
package wifiagent

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"gorm.io/gorm"

	"frps_helper/internal/metrics"
	"frps_helper/pkg/logger"
)

const (
	// PathPrefix 设备面 6999 上的 wifiagent 路由前缀。
	PathPrefix = "/api/wifiagent/v1"
	// MaxBodyBytes 单批上限（约束 C-02：32KB）。
	MaxBodyBytes = 32768
	// SchemaVersion 当前契约版本。
	SchemaVersion = "1.0"
)

// Handler 处理设备上报。
type Handler struct {
	db   *gorm.DB
	auth *Authenticator
}

// Register 在设备面 mux 上注册 wifiagent 路由。
func Register(mux *http.ServeMux, db *gorm.DB) {
	if mux == nil || db == nil {
		return
	}
	h := &Handler{db: db, auth: NewAuthenticator(db)}
	mux.HandleFunc(PathPrefix+"/batches", h.handleBatches)
	mux.HandleFunc(PathPrefix+"/config", h.handleConfig)
	mux.HandleFunc(PathPrefix+"/gap", h.handleGap)
	mux.HandleFunc(PathPrefix+"/commands", h.handleCommands)
	mux.HandleFunc(PathPrefix+"/commands/", h.handleCommandResult)
}

type apiResp struct {
	ErrorCode int         `json:"error_code"`
	Msg       string      `json:"msg"`
	Body      interface{} `json:"body,omitempty"`
}

type batchAck struct {
	AckSeq    uint64 `json:"ack_seq"`
	ServerTS  int64  `json:"server_ts"`
	Duplicate bool   `json:"duplicate"`
}

type batchEnvelope struct {
	SchemaVersion string          `json:"schema_version"`
	DeviceID      string          `json:"device_id"`
	BootID        string          `json:"boot_id"`
	BatchType     string          `json:"batch_type"`
	Type          string          `json:"type"`
	SeqFrom       uint64          `json:"seq_from"`
	SeqTo         uint64          `json:"seq_to"`
	Seq           uint64          `json:"seq"`
	TSDevice      int64           `json:"ts_device"`
	TSQuality     string          `json:"ts_quality"`
	Critical      bool            `json:"critical"`
	Key           string          `json:"key"`
	Payload       json.RawMessage `json:"payload"`
}

func (e *batchEnvelope) normalize() error {
	e.BatchType = strings.ToLower(strings.TrimSpace(e.BatchType))
	e.Type = strings.ToLower(strings.TrimSpace(e.Type))
	if e.BootID == "" {
		return errors.New("boot_id required")
	}
	if e.Type == "event" {
		if e.Seq == 0 {
			return errors.New("seq required")
		}
		e.BatchType = "event"
		e.SeqFrom = e.Seq
		e.SeqTo = e.Seq
		if len(e.Payload) == 0 {
			e.Payload = json.RawMessage("{}")
		}
		if e.TSQuality == "" {
			e.TSQuality = "ok"
		}
		return nil
	}
	switch e.BatchType {
	case "kpi", "low":
	default:
		return errors.New("batch_type invalid")
	}
	if e.SeqFrom == 0 || e.SeqTo < e.SeqFrom {
		return errors.New("seq invalid")
	}
	if len(e.Payload) == 0 {
		e.Payload = json.RawMessage("[]")
	}
	if e.TSQuality == "" {
		e.TSQuality = "ok"
	}
	return nil
}

func (h *Handler) handleBatches(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, -1005, "method not allowed", nil)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeJSON(w, http.StatusRequestEntityTooLarge, -1004, "body too large", nil)
		} else {
			writeJSON(w, http.StatusBadRequest, -1000, "read body", nil)
		}
		return
	}
	dev, err := h.auth.Authenticate(r, raw)
	if err != nil {
		h.logAuthFailure(err)
		writeJSON(w, http.StatusUnauthorized, -1001, "unauthorized", nil)
		return
	}
	var env batchEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		metrics.WAIngestTotal.WithLabelValues("unknown", "bad_request").Inc()
		writeJSON(w, http.StatusBadRequest, -1002, "bad json", nil)
		return
	}
	if env.SchemaVersion != "" && env.SchemaVersion != SchemaVersion {
		metrics.WAIngestTotal.WithLabelValues(ingestType(&env), "bad_request").Inc()
		writeJSON(w, http.StatusBadRequest, -1002, "schema version", nil)
		return
	}
	if env.DeviceID != "" && env.DeviceID != dev.DeviceID {
		metrics.WAIngestTotal.WithLabelValues(ingestType(&env), "bad_request").Inc()
		writeJSON(w, http.StatusBadRequest, -1002, "device mismatch", nil)
		return
	}
	if err := env.normalize(); err != nil {
		metrics.WAIngestTotal.WithLabelValues(ingestType(&env), "bad_request").Inc()
		writeJSON(w, http.StatusBadRequest, -1002, err.Error(), nil)
		return
	}
	batchID := strings.TrimSpace(r.Header.Get("X-Batch-Id"))
	if batchID == "" || len(batchID) > 160 {
		metrics.WAIngestTotal.WithLabelValues(ingestType(&env), "bad_request").Inc()
		writeJSON(w, http.StatusBadRequest, -1003, "missing batch id", nil)
		return
	}
	tenant := dev.TenantOrgID
	if tenant == "" {
		tenant = "default"
	}
	ack, duplicate, err := h.process(dev.DeviceID, tenant, batchID, &env, raw)
	if err != nil {
		if errors.Is(err, ErrConflict) {
			metrics.WAIngestTotal.WithLabelValues(ingestType(&env), "conflict").Inc()
			writeJSON(w, http.StatusConflict, -1006, "batch id conflict", nil)
			return
		}
		metrics.WAIngestTotal.WithLabelValues(ingestType(&env), "error").Inc()
		logger.Errorf("wifiagent ingest failed device=%s batch=%s: %v", dev.DeviceID, batchID, err)
		writeJSON(w, http.StatusInternalServerError, -1500, "ingest failed", nil)
		return
	}
	result := "ok"
	if duplicate {
		result = "duplicate"
	}
	if !duplicate {
		// 告警引擎钩子：抽取指标点/事件并评估（失败只记日志，不影响上报链路）。
		Eng.OnBatch(dev.DeviceID, tenant, &env)
	}
	metrics.WAIngestTotal.WithLabelValues(ingestType(&env), result).Inc()
	metrics.WABatchBytes.Observe(float64(len(raw)))
	metrics.WAIngestDuration.Observe(time.Since(start).Seconds())
	writeJSON(w, http.StatusOK, 0, "ok", batchAck{
		AckSeq:    ack,
		ServerTS:  nowMillis(),
		Duplicate: duplicate,
	})
}

func writeJSON(w http.ResponseWriter, status, code int, msg string, body interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(apiResp{ErrorCode: code, Msg: msg, Body: body})
}

func nowMillis() int64 { return time.Now().UnixMilli() }

func ingestType(env *batchEnvelope) string {
	if env == nil {
		return "unknown"
	}
	if env.BatchType != "" {
		return env.BatchType
	}
	if env.Type != "" {
		return env.Type
	}
	return "unknown"
}
