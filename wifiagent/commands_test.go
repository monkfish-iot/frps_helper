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
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"frps_helper/models"
)

func signedRequest(t *testing.T, priv *rsa.PrivateKey, deviceID, method, path string,
	body []byte) *http.Request {
	t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	ts := time.Now().Unix()
	nonceRaw := make([]byte, 16)
	if _, err := rand.Read(nonceRaw); err != nil {
		t.Fatalf("nonce: %v", err)
	}
	nonce := base64.StdEncoding.EncodeToString(nonceRaw)
	canonical := fmt.Sprintf("%s\n%s\n%d\n%s\n%s",
		AuthChannel, deviceID, ts, nonce, sha256Hex(body))
	sum := sha256.Sum256([]byte(canonical))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	req.Header.Set("Authorization", fmt.Sprintf(
		"%s device_id=%s,ts=%d,nonce=%s,sig=%s",
		AuthChannel, deviceID, ts, nonce, base64.StdEncoding.EncodeToString(sig)))
	return req
}

func TestCommandIssueFetchResult(t *testing.T) {
	db := testDB(t)
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	if err := db.Create(&models.Device{
		DeviceID: "dev1", TenantOrgID: "default", PubKey: string(pubPEM),
	}).Error; err != nil {
		t.Fatal(err)
	}

	mmux := http.NewServeMux()
	RegisterManage(mmux, db)
	resp := doManage(t, mmux, http.MethodPost, "/api/v1/wifiagent/commands",
		`{"device_id":"dev1","kind":"scan"}`)
	if resp.ErrorCode != 0 {
		t.Fatalf("issue scan: %+v", resp)
	}
	var issued struct {
		ID uint64 `json:"id"`
	}
	if err := json.Unmarshal(resp.Body, &issued); err != nil || issued.ID == 0 {
		t.Fatalf("issue body=%s err=%v", resp.Body, err)
	}

	resp = doManage(t, mmux, http.MethodPost, "/api/v1/wifiagent/commands",
		`{"device_id":"dev1","kind":"scan"}`)
	if resp.ErrorCode != -1008 {
		t.Fatalf("scan should be rate limited: %+v", resp)
	}
	resp = doManage(t, mmux, http.MethodPost, "/api/v1/wifiagent/commands",
		`{"device_id":"dev1","kind":"probe"}`)
	if resp.ErrorCode != 0 {
		t.Fatalf("issue probe: %+v", resp)
	}
	resp = doManage(t, mmux, http.MethodPost, "/api/v1/wifiagent/commands",
		`{"device_id":"dev1","kind":"action","params":{"cmd":"reboot"}}`)
	if resp.ErrorCode != -1007 {
		t.Fatalf("action must be rejected: %+v", resp)
	}

	dmux := http.NewServeMux()
	Register(dmux, db)
	req := signedRequest(t, priv, "dev1", http.MethodGet,
		PathPrefix+"/commands", nil)
	rr := httptest.NewRecorder()
	dmux.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("fetch status=%d body=%s", rr.Code, rr.Body.String())
	}
	var fetched struct {
		Body struct {
			Items []commandView `json:"items"`
		} `json:"body"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &fetched); err != nil {
		t.Fatalf("fetch decode: %v", err)
	}
	if len(fetched.Body.Items) != 2 {
		t.Fatalf("fetched items=%d", len(fetched.Body.Items))
	}

	resultBody := []byte(`{"state":"done","result":{"ok":true}}`)
	req = signedRequest(t, priv, "dev1", http.MethodPost,
		fmt.Sprintf("%s/commands/%d/result", PathPrefix, issued.ID), resultBody)
	rr = httptest.NewRecorder()
	dmux.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("result status=%d body=%s", rr.Code, rr.Body.String())
	}
	var cmd models.WACommand
	if err := db.First(&cmd, issued.ID).Error; err != nil {
		t.Fatal(err)
	}
	if cmd.State != commandDone || cmd.FinishedAt == nil {
		t.Fatalf("cmd=%+v", cmd)
	}
}

func TestCommandExpire(t *testing.T) {
	db := testDB(t)
	if err := db.Create(&models.WACommand{
		DeviceID: "dev1", Kind: "probe", State: commandPending,
		ExpiresAt: time.Now().Add(-time.Minute),
	}).Error; err != nil {
		t.Fatal(err)
	}
	expireCommands(db, "dev1")
	var cmd models.WACommand
	if err := db.First(&cmd).Error; err != nil {
		t.Fatal(err)
	}
	if cmd.State != commandExpired {
		t.Fatalf("state=%s", cmd.State)
	}
}
