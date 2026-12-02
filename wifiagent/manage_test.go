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
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"frps_helper/models"
)

func TestManageQueries(t *testing.T) {
	db := testDB(t)
	if err := db.Create(&models.WADeviceState{
		DeviceID: "dev1", TenantOrgID: "default", BootID: "b1", LastSeq: 1,
	}).Error; err != nil {
		t.Fatalf("state: %v", err)
	}
	if err := db.Create(&models.WABatch{
		BatchID: "b1-1-1-x", DeviceID: "dev1", BootID: "b1", BatchType: "kpi",
		SeqFrom: 1, SeqTo: 1, Digest: "d", Size: 2,
	}).Error; err != nil {
		t.Fatalf("batch: %v", err)
	}
	if err := db.Create(&models.WAEvent{
		DeviceID: "dev1", BootID: "b1", Seq: 1, Key: "G3",
	}).Error; err != nil {
		t.Fatalf("event: %v", err)
	}
	if err := db.Create(&models.WAGap{
		DeviceID: "dev1", BootID: "b1", FromSeq: 2, ToSeq: 3, DetectedAt: time.Now(),
	}).Error; err != nil {
		t.Fatalf("gap: %v", err)
	}

	mux := http.NewServeMux()
	RegisterManage(mux, db)
	paths := []string{
		"/api/v1/wifiagent/devices?device_id=dev1",
		"/api/v1/wifiagent/batches?device_id=dev1&batch_type=kpi",
		"/api/v1/wifiagent/events?device_id=dev1",
		"/api/v1/wifiagent/gaps?device_id=dev1",
	}
	for _, p := range paths {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("%s status=%d", p, rr.Code)
		}
		var resp struct {
			ErrorCode int `json:"error_code"`
			Body      struct {
				Total int64 `json:"total"`
			} `json:"body"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
			t.Fatalf("%s decode: %v", p, err)
		}
		if resp.ErrorCode != 0 || resp.Body.Total != 1 {
			t.Fatalf("%s resp=%+v", p, resp)
		}
	}
}
