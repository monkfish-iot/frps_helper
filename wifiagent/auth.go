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
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"gorm.io/gorm"

	"frps_helper/models"
)

const (
	// AuthChannel 与设备端 WA_AUTH_CHANNEL 保持一致。
	AuthChannel = "wifiagent-auth-v1"
	// TSWindow 时间戳容差（设备端 ±300s）。
	TSWindow = 300 * time.Second
	// NonceTTL nonce 防重放窗口。
	NonceTTL = 300 * time.Second
)

// ErrUnauthorized 鉴权失败（不向客户端暴露具体原因）。
var ErrUnauthorized = errors.New("wifiagent: unauthorized")

// AuthError 带内部原因的鉴权失败，供指标与日志分类。
type AuthError struct {
	Reason string
}

func (e *AuthError) Error() string { return "wifiagent: unauthorized: " + e.Reason }

// Unwrap 保持 errors.Is(err, ErrUnauthorized) 成立。
func (e *AuthError) Unwrap() error { return ErrUnauthorized }

func authErr(reason string) error { return &AuthError{Reason: reason} }

// Authenticator 校验 wifiagent-auth-v1 签名并做 nonce 防重放。
type Authenticator struct {
	db     *gorm.DB
	ttl    time.Duration
	mu     sync.Mutex
	nonces map[string]time.Time
}

func NewAuthenticator(db *gorm.DB) *Authenticator {
	return &Authenticator{
		db:     db,
		ttl:    NonceTTL,
		nonces: make(map[string]time.Time),
	}
}

// Authenticate 校验请求头与 body 签名，返回设备记录。
func (a *Authenticator) Authenticate(r *http.Request, body []byte) (*models.Device, error) {
	if a == nil || a.db == nil || r == nil {
		return nil, authErr("internal")
	}
	raw := strings.TrimSpace(r.Header.Get("Authorization"))
	prefix := AuthChannel + " "
	if !strings.HasPrefix(raw, prefix) {
		return nil, authErr("header")
	}
	fields := parseAuthFields(strings.TrimPrefix(raw, prefix))
	deviceID := fields["device_id"]
	tsRaw := fields["ts"]
	nonce := fields["nonce"]
	sigRaw := fields["sig"]
	if deviceID == "" || tsRaw == "" || nonce == "" || sigRaw == "" {
		return nil, authErr("header")
	}
	ts, err := strconv.ParseInt(tsRaw, 10, 64)
	if err != nil {
		return nil, authErr("timestamp")
	}
	now := time.Now()
	if diff := now.Sub(time.Unix(ts, 0)); diff > TSWindow || diff < -TSWindow {
		return nil, authErr("timestamp")
	}
	sig, err := base64.StdEncoding.DecodeString(sigRaw)
	if err != nil || len(sig) == 0 || len(sig) > 4096 {
		return nil, authErr("signature")
	}

	var dev models.Device
	if err := a.db.Where("device_id = ? AND deleted_at IS NULL", deviceID).
		First(&dev).Error; err != nil {
		return nil, authErr("device")
	}
	pub, err := parseRSAPublicKey(dev.PubKey)
	if err != nil {
		return nil, authErr("pubkey")
	}
	canonical := fmt.Sprintf("%s\n%s\n%d\n%s\n%s",
		AuthChannel, deviceID, ts, nonce, sha256Hex(body))
	digest := sha256.Sum256([]byte(canonical))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
		return nil, authErr("signature")
	}
	if !a.useNonce(deviceID+"|"+nonce, now) {
		return nil, authErr("replay")
	}
	return &dev, nil
}

func parseAuthFields(s string) map[string]string {
	out := make(map[string]string, 4)
	for _, part := range strings.Split(s, ",") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) == 2 {
			out[strings.TrimSpace(kv[0])] = strings.TrimSpace(kv[1])
		}
	}
	return out
}

func parseRSAPublicKey(pemStr string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, authErr("pubkey")
	}
	if key, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
		if rp, ok := key.(*rsa.PublicKey); ok {
			return rp, nil
		}
	}
	if rp, err := x509.ParsePKCS1PublicKey(block.Bytes); err == nil {
		return rp, nil
	}
	return nil, authErr("pubkey")
}

func (a *Authenticator) useNonce(key string, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for k, seen := range a.nonces {
		if now.Sub(seen) > a.ttl {
			delete(a.nonces, k)
		}
	}
	if _, ok := a.nonces[key]; ok {
		return false
	}
	a.nonces[key] = now
	return true
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
