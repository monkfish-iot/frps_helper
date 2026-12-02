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
	"fmt"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"

	"frps_helper/models"
)

func testDB(t *testing.T) *gorm.DB {
	t.Helper()
	dsn := fmt.Sprintf("file:wa_test_%d?mode=memory&cache=shared", time.Now().UnixNano())
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if err := db.AutoMigrate(&models.WADeviceState{}, &models.WABatch{},
		&models.WAEvent{}, &models.WAGap{}, &models.WAConfig{},
		&models.WACommand{}, &models.Device{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return db
}

func TestNormalizeEvent(t *testing.T) {
	env := &batchEnvelope{BootID: "b1", Type: "event", Seq: 7,
		Payload: json.RawMessage(`{"event":"G3"}`)}
	if err := env.normalize(); err != nil {
		t.Fatalf("normalize: %v", err)
	}
	if env.BatchType != "event" || env.SeqFrom != 7 || env.SeqTo != 7 {
		t.Fatalf("unexpected normalize: %+v", env)
	}
}

func TestProcessIdempotent(t *testing.T) {
	db := testDB(t)
	h := &Handler{db: db}
	env := &batchEnvelope{BootID: "b1", BatchType: "kpi", SeqFrom: 1, SeqTo: 2,
		Payload: json.RawMessage(`[{"id":"A2"}]`)}
	raw := []byte(`{"body":1}`)

	ack, dup, err := h.process("dev1", "default", "b1-1-2-x", env, raw)
	if err != nil || dup || ack != 2 {
		t.Fatalf("first: ack=%d dup=%v err=%v", ack, dup, err)
	}
	ack, dup, err = h.process("dev1", "default", "b1-1-2-x", env, raw)
	if err != nil || !dup || ack != 2 {
		t.Fatalf("second: ack=%d dup=%v err=%v", ack, dup, err)
	}
	var count int64
	db.Model(&models.WABatch{}).Count(&count)
	if count != 1 {
		t.Fatalf("batch rows=%d", count)
	}
	var state models.WADeviceState
	if err := db.First(&state, "device_id = ?", "dev1").Error; err != nil {
		t.Fatalf("state: %v", err)
	}
	if state.LastSeq != 2 {
		t.Fatalf("last_seq=%d", state.LastSeq)
	}
}

func TestProcessConflictAndGap(t *testing.T) {
	db := testDB(t)
	h := &Handler{db: db}
	env := &batchEnvelope{BootID: "b1", BatchType: "kpi", SeqFrom: 1, SeqTo: 1,
		Payload: json.RawMessage(`[]`)}
	if _, _, err := h.process("dev1", "default", "b1-1-1-a", env, []byte("a")); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if _, _, err := h.process("dev1", "default", "b1-1-1-a", env, []byte("b")); err != ErrConflict {
		t.Fatalf("conflict err=%v", err)
	}

	ev := &batchEnvelope{BootID: "b1", Type: "event", Seq: 5,
		Payload: json.RawMessage(`{"event":"G3"}`)}
	if err := ev.normalize(); err != nil {
		t.Fatalf("normalize event: %v", err)
	}
	if _, _, err := h.process("dev1", "default", "b1-5-5-e", ev, []byte("e")); err != nil {
		t.Fatalf("event: %v", err)
	}
	var gaps, events int64
	db.Model(&models.WAGap{}).Count(&gaps)
	db.Model(&models.WAEvent{}).Count(&events)
	if gaps != 1 || events != 1 {
		t.Fatalf("gaps=%d events=%d", gaps, events)
	}
}
