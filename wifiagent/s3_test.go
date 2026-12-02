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
	"strings"
	"testing"

	"frps_helper/models"
)

type manageResp struct {
	ErrorCode int             `json:"error_code"`
	Body      json.RawMessage `json:"body"`
}

func doManage(t *testing.T, mux *http.ServeMux, method, path, body string) manageResp {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	var resp manageResp
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("%s %s decode: %v", method, path, err)
	}
	return resp
}

func TestConfigPublishAndGet(t *testing.T) {
	db := testDB(t)
	mux := http.NewServeMux()
	RegisterManage(mux, db)

	body := `{"tenant_org_id":"default","published_by":"tester",` +
		`"content":{"cloud":{"push_endpoint":"https://x/api/batches"},"status_port":8898}}`
	resp := doManage(t, mux, http.MethodPut, "/api/v1/wifiagent/config", body)
	if resp.ErrorCode != 0 {
		t.Fatalf("publish: %+v", resp)
	}
	var pub struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(resp.Body, &pub); err != nil || pub.Version == "" {
		t.Fatalf("publish body=%s err=%v", resp.Body, err)
	}

	resp = doManage(t, mux, http.MethodGet, "/api/v1/wifiagent/config?tenant_org_id=default", "")
	if resp.ErrorCode != 0 {
		t.Fatalf("get: %+v", resp)
	}
	var got models.WAConfig
	if err := json.Unmarshal(resp.Body, &got); err != nil {
		t.Fatalf("get decode: %v", err)
	}
	if got.Version != pub.Version || len(got.Content) == 0 || !got.Active {
		t.Fatalf("get cfg=%+v", got)
	}

	resp = doManage(t, mux, http.MethodPut, "/api/v1/wifiagent/config", body)
	if resp.ErrorCode != 0 {
		t.Fatalf("republish: %+v", resp)
	}
	var active int64
	db.Model(&models.WAConfig{}).Where("active = ?", true).Count(&active)
	if active != 1 {
		t.Fatalf("active configs=%d", active)
	}
}

func TestFindActiveConfigPrecedence(t *testing.T) {
	db := testDB(t)
	tenantCfg := models.WAConfig{TenantOrgID: "org1", DeviceID: "", Version: "v-tenant",
		Content: []byte(`{"a":1}`), Active: true}
	devCfg := models.WAConfig{TenantOrgID: "org1", DeviceID: "dev1", Version: "v-dev",
		Content: []byte(`{"a":2}`), Active: true}
	if err := db.Create(&tenantCfg).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&devCfg).Error; err != nil {
		t.Fatal(err)
	}
	got, err := findActiveConfig(db, "org1", "dev1")
	if err != nil || got.Version != "v-dev" {
		t.Fatalf("dev precedence: %+v err=%v", got, err)
	}
	got, err = findActiveConfig(db, "org1", "dev2")
	if err != nil || got.Version != "v-tenant" {
		t.Fatalf("tenant fallback: %+v err=%v", got, err)
	}
}

func TestETagMatch(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("If-None-Match", `W/"abc"`)
	if !etagMatch(req, "abc") {
		t.Fatal("weak etag should match")
	}
	if etagMatch(req, "def") {
		t.Fatal("different etag must not match")
	}
}

func TestGapRecordAndResolve(t *testing.T) {
	db := testDB(t)
	mux := http.NewServeMux()
	RegisterManage(mux, db)

	if err := recordGap(db, "dev1", "b1", 5, 7); err != nil {
		t.Fatal(err)
	}
	if err := recordGap(db, "dev1", "b1", 5, 7); err != nil {
		t.Fatal(err)
	}
	var count int64
	db.Model(&models.WAGap{}).Count(&count)
	if count != 1 {
		t.Fatalf("gap rows=%d", count)
	}
	var gap models.WAGap
	if err := db.First(&gap).Error; err != nil {
		t.Fatal(err)
	}
	body := `{"id":` + jsonUint(gap.ID) + `}`
	resp := doManage(t, mux, http.MethodPost, "/api/v1/wifiagent/gaps/resolve", body)
	if resp.ErrorCode != 0 {
		t.Fatalf("resolve: %+v", resp)
	}
	var after models.WAGap
	if err := db.First(&after, gap.ID).Error; err != nil {
		t.Fatal(err)
	}
	if after.ResolvedAt == nil {
		t.Fatal("resolved_at not set")
	}
}

func jsonUint(v uint64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
