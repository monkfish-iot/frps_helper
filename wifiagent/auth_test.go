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
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"frps_helper/models"
	"frps_helper/pkg/logger"
)

func TestAuthenticate(t *testing.T) {
	db := testDB(t)
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	dev := models.Device{DeviceID: "dev1", TenantOrgID: "default", PubKey: string(pubPEM)}
	if err := db.Create(&dev).Error; err != nil {
		t.Fatalf("create device: %v", err)
	}

	body := []byte(`{"schema_version":"1.0","boot_id":"b1"}`)
	ts := time.Now().Unix()
	nonce := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	canonical := fmt.Sprintf("%s\n%s\n%d\n%s\n%s", AuthChannel, "dev1", ts, nonce, sha256Hex(body))
	sum := sha256.Sum256([]byte(canonical))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	header := fmt.Sprintf("%s device_id=dev1,ts=%d,nonce=%s,sig=%s",
		AuthChannel, ts, nonce, base64.StdEncoding.EncodeToString(sig))

	req := httptest.NewRequest(http.MethodPost, PathPrefix+"/batches", bytes.NewReader(body))
	req.Header.Set("Authorization", header)
	a := NewAuthenticator(db)
	got, err := a.Authenticate(req, body)
	if err != nil || got.DeviceID != "dev1" {
		t.Fatalf("auth ok: dev=%v err=%v", got, err)
	}
	if _, err := a.Authenticate(req, body); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("replay must fail, got %v", err)
	}

	badBody := append([]byte{}, body...)
	badBody[0] = '['
	req2 := httptest.NewRequest(http.MethodPost, PathPrefix+"/batches", bytes.NewReader(badBody))
	req2.Header.Set("Authorization", header)
	if _, err := a.Authenticate(req2, badBody); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("tampered body must fail, got %v", err)
	}
}

func TestHandlerRejects(t *testing.T) {
	logger.InitLogger(&logger.LogConfig{Level: "error", Output: "stdout"})
	db := testDB(t)
	h := &Handler{db: db, auth: NewAuthenticator(db)}

	req := httptest.NewRequest(http.MethodPost, PathPrefix+"/batches", strings.NewReader("{}"))
	rr := httptest.NewRecorder()
	h.handleBatches(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("no auth status=%d", rr.Code)
	}

	big := bytes.Repeat([]byte("a"), MaxBodyBytes+1)
	req = httptest.NewRequest(http.MethodPost, PathPrefix+"/batches", bytes.NewReader(big))
	rr = httptest.NewRecorder()
	h.handleBatches(rr, req)
	if rr.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("big body status=%d", rr.Code)
	}
}
