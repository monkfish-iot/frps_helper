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

package radius

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2866"
	"layeh.com/radius/rfc2869"

	"frps_helper/pkg/logger"
)

// HTTP(S) 认证源：协议见仓库根目录 HTTP认证源服务器端开发手册.md。
// 请求 POST JSON，sign=md5(除 sign 外字段按 key 字典序 key=value& 拼接 + "&key="+secret)；
// 应答 error_code=0 成功（body 的 session_timeout/idle_timeout/acct_update_interval
// 映射到 RADIUS Session-Timeout(27)/Idle-Timeout(28)/Acct-Interim-Interval(85)），非 0 拒绝。

// httpAuthRequest 认证请求（timestamp 为数字，sign 条件携带）。
type httpAuthRequest struct {
	Username     string `json:"username"`
	Password     string `json:"password"`
	PasswordType string `json:"password_type"`
	AuthType     string `json:"auth_type"`
	MAC          string `json:"mac"`
	IP           string `json:"ip"`
	NasIP        string `json:"nas_ip"`
	NasID        string `json:"nas_id"`
	Timestamp    int64  `json:"timestamp"`
	Sign         string `json:"sign,omitempty"`
}

// httpAuthResponse 认证应答。
type httpAuthResponse struct {
	ErrorCode int    `json:"error_code"`
	Msg       string `json:"msg"`
	Body      struct {
		SessionTimeout       int    `json:"session_timeout"`
		IdleTimeout          int    `json:"idle_timeout"`
		AcctUpdateInterval   int    `json:"acct_update_interval"`
		MaxOnline            uint32 `json:"max_online"`
		OnlineConflictPolicy uint32 `json:"online_conflict_policy"`
	} `json:"body"`
}

// httpAcctRequest 记账请求。
type httpAcctRequest struct {
	Username       string `json:"username"`
	IP             string `json:"ip"`
	MAC            string `json:"mac"`
	SessionID      string `json:"session_id"`
	AcctStatus     int    `json:"acct_status"`
	AcctData       int64  `json:"acct_data"`
	AcctOnlineTime int64  `json:"acct_online_time"`
	InBytes        int64  `json:"in_bytes"`
	OutBytes       int64  `json:"out_bytes"`
	NasIP          string `json:"nas_ip"`
	NasID          string `json:"nas_id"`
	Timestamp      int64  `json:"timestamp"`
	Sign           string `json:"sign,omitempty"`
}

// forwardHTTPAuth 将设备 RADIUS 认证转发到 HTTP(S) 认证源。
func (rs *RadiusServer) forwardHTTPAuth(ctx context.Context, w radius.ResponseWriter,
	p *radius.Packet, userName, remoteAddr string) {

	c := rs.c()
	if c.HTTPAuthURL == "" {
		logger.Warnf("[RADIUS AUTH] HTTP reject: http_auth_url not configured, user=%s", userName)
		w.Write(p.Response(radius.CodeAccessReject))
		return
	}
	if userName == "" {
		logger.Warnf("[RADIUS AUTH] HTTP reject: empty username from %s", remoteAddr)
		w.Write(p.Response(radius.CodeAccessReject))
		return
	}

	password, has, pwSource := rs.resolveProxyPassword(p, c)
	if !has || len(password) == 0 {
		logger.Warnf("[RADIUS AUTH] HTTP reject: empty password user=%s", userName)
		w.Write(p.Response(radius.CodeAccessReject))
		return
	}

	req := rs.buildHTTPAuthRequest(c, p, userName, password)
	logger.Infof("[RADIUS AUTH] HTTP forward to %s: user=%s password_source=%s",
		c.HTTPAuthURL, userName, pwSource)

	body, err := httpPostJSON(ctx, c, c.HTTPAuthURL, req)
	if err != nil {
		logger.Errorf("[RADIUS AUTH] HTTP auth request failed: user=%s err=%v", userName, err)
		w.Write(p.Response(radius.CodeAccessReject))
		return
	}

	var resp httpAuthResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		logger.Errorf("[RADIUS AUTH] HTTP auth reply decode failed: user=%s err=%v", userName, err)
		w.Write(p.Response(radius.CodeAccessReject))
		return
	}
	if resp.ErrorCode != 0 {
		logger.Warnf("[RADIUS AUTH] HTTP reject: user=%s error_code=%d msg=%q",
			userName, resp.ErrorCode, resp.Msg)
		w.Write(p.Response(radius.CodeAccessReject))
		return
	}

	// 并发上限 + 下线最早会话：设备将踢除最早会话，按中心在线表补记被踢事件。
	rs.logConcurrencyKick(userName, resp.Body.MaxOnline, resp.Body.OnlineConflictPolicy,
		nasIP(p, c), rfc2865.NASIdentifier_GetString(p))

	reply := p.Response(radius.CodeAccessAccept)
	if resp.Body.SessionTimeout > 0 {
		if err := rfc2865.SessionTimeout_Add(reply, rfc2865.SessionTimeout(resp.Body.SessionTimeout)); err != nil {
			logger.Warnf("[RADIUS AUTH] add session-timeout failed: %v", err)
		}
	}
	if resp.Body.IdleTimeout > 0 {
		if err := rfc2865.IdleTimeout_Add(reply, rfc2865.IdleTimeout(resp.Body.IdleTimeout)); err != nil {
			logger.Warnf("[RADIUS AUTH] add idle-timeout failed: %v", err)
		}
	}
	if resp.Body.AcctUpdateInterval > 0 {
		if err := rfc2869.AcctInterimInterval_Add(reply,
			rfc2869.AcctInterimInterval(resp.Body.AcctUpdateInterval)); err != nil {
			logger.Warnf("[RADIUS AUTH] add acct-interim-interval failed: %v", err)
		}
	}

	// 并发会话策略透传给设备 webauthd（VSA 10086 子属性 54/55）
	var policyItems []monkfishVSAItem
	policyItems = appendOnlinePolicyItems(policyItems,
		resp.Body.MaxOnline, resp.Body.OnlineConflictPolicy)
	appendMonkfishVSAs(reply, policyItems)

	logger.Infof("[RADIUS AUTH] accept (http): user=%s session_timeout=%d idle_timeout=%d interim=%d max_online=%d policy=%d",
		userName, resp.Body.SessionTimeout, resp.Body.IdleTimeout,
		resp.Body.AcctUpdateInterval, resp.Body.MaxOnline, resp.Body.OnlineConflictPolicy)
	w.Write(reply)
}

// buildHTTPAuthRequest 组装认证请求；password_type=md5 时发送小写 md5 hex。
func (rs *RadiusServer) buildHTTPAuthRequest(c *Config, p *radius.Packet, userName string, password []byte) httpAuthRequest {
	pwType := c.HTTPPasswordType
	pw := string(password)
	if pwType == "md5" {
		sum := md5.Sum(password)
		pw = hex.EncodeToString(sum[:])
	}
	ts := time.Now().Unix()

	req := httpAuthRequest{
		Username:     userName,
		Password:     pw,
		PasswordType: pwType,
		AuthType:     "portal",
		MAC:          normalizeMAC(rfc2865.CallingStationID_GetString(p)),
		IP:           framedIP(p),
		NasIP:        nasIP(p, c),
		NasID:        rfc2865.NASIdentifier_GetString(p),
		Timestamp:    ts,
	}
	if c.HTTPSharedSecret != "" {
		req.Sign = httpCalcSign(map[string]string{
			"username":      req.Username,
			"password":      req.Password,
			"password_type": req.PasswordType,
			"auth_type":     req.AuthType,
			"mac":           req.MAC,
			"ip":            req.IP,
			"nas_ip":        req.NasIP,
			"nas_id":        req.NasID,
			"timestamp":     strconv.FormatInt(ts, 10),
		}, c.HTTPSharedSecret)
	}
	return req
}

// forwardHTTPAcctAsync 异步转发记账请求（fire-and-forget，不阻塞应答）。
// 不纳入 rs.wg：处理协程由 UDP 服务自身的等待组跟踪，服务关闭时 rs.ctx 被取消，
// 本次请求会立即失败退出，避免与 Wait 并发 Add 造成 WaitGroup 误用。
func (rs *RadiusServer) forwardHTTPAcctAsync(p *radius.Packet) {
	ctx := rs.ctx
	go func() {
		reqCtx, cancel := context.WithTimeout(ctx, time.Duration(rs.c().HTTPTimeout)*time.Second)
		defer cancel()
		rs.forwardHTTPAcct(reqCtx, p)
	}()
}

// forwardHTTPAcct 转发 Accounting-Request 到 http acct_url（失败仅记日志）。
func (rs *RadiusServer) forwardHTTPAcct(ctx context.Context, p *radius.Packet) {
	c := rs.c()
	if c.HTTPAcctURL == "" {
		return
	}
	status, ok := httpAcctStatus(rfc2866.AcctStatusType_Get(p))
	if !ok {
		logger.Debugf("[RADIUS ACCT] HTTP skip unknown status type: %d",
			rfc2866.AcctStatusType_Get(p))
		return
	}

	in := gigawordsToBytes(uint32(rfc2866.AcctInputOctets_Get(p)), uint32(rfc2869.AcctInputGigawords_Get(p)))
	out := gigawordsToBytes(uint32(rfc2866.AcctOutputOctets_Get(p)), uint32(rfc2869.AcctOutputGigawords_Get(p)))
	online := int64(rfc2866.AcctSessionTime_Get(p))
	ts := time.Now().Unix()

	req := httpAcctRequest{
		Username:       rfc2865.UserName_GetString(p),
		IP:             framedIP(p),
		MAC:            normalizeMAC(rfc2865.CallingStationID_GetString(p)),
		SessionID:      rfc2866.AcctSessionID_GetString(p),
		AcctStatus:     status,
		AcctData:       (in + out) / 1048576,
		AcctOnlineTime: online,
		InBytes:        in,
		OutBytes:       out,
		NasIP:          nasIP(p, c),
		NasID:          rfc2865.NASIdentifier_GetString(p),
		Timestamp:      ts,
	}
	if c.HTTPSharedSecret != "" {
		req.Sign = httpCalcSign(map[string]string{
			"username":         req.Username,
			"ip":               req.IP,
			"mac":              req.MAC,
			"session_id":       req.SessionID,
			"acct_status":      strconv.Itoa(req.AcctStatus),
			"acct_data":        strconv.FormatInt(req.AcctData, 10),
			"acct_online_time": strconv.FormatInt(req.AcctOnlineTime, 10),
			"in_bytes":         strconv.FormatInt(req.InBytes, 10),
			"out_bytes":        strconv.FormatInt(req.OutBytes, 10),
			"nas_ip":           req.NasIP,
			"nas_id":           req.NasID,
			"timestamp":        strconv.FormatInt(ts, 10),
		}, c.HTTPSharedSecret)
	}

	if _, err := httpPostJSON(ctx, c, c.HTTPAcctURL, req); err != nil {
		logger.Warnf("[RADIUS ACCT] HTTP acct forward failed: session=%s status=%d err=%v",
			req.SessionID, req.AcctStatus, err)
		return
	}
	logger.Infof("[RADIUS ACCT] HTTP acct forwarded: session=%s status=%d in=%d out=%d",
		req.SessionID, req.AcctStatus, req.InBytes, req.OutBytes)
}

// httpAcctStatus 将 RADIUS Acct-Status-Type 映射为 HTTP 手册口径：
// 1=Start、2=Interim、0=Stop（仅这三类转发）。
func httpAcctStatus(t rfc2866.AcctStatusType) (int, bool) {
	switch t {
	case rfc2866.AcctStatusType_Value_Start:
		return 1, true
	case rfc2866.AcctStatusType_Value_InterimUpdate:
		return 2, true
	case rfc2866.AcctStatusType_Value_Stop:
		return 0, true
	}
	return 0, false
}

// httpPostJSON POST JSON 并返回应答体（非 200 或读取失败视为错误）。
func httpPostJSON(ctx context.Context, c *Config, url string, payload interface{}) ([]byte, error) {
	buf, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal payload: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(buf))
	if err != nil {
		return nil, fmt.Errorf("new request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{
		Timeout: time.Duration(c.HTTPTimeout) * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: !c.HTTPTLSVerify},
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return nil, fmt.Errorf("read reply: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected http status %d", resp.StatusCode)
	}
	return body, nil
}

// httpCalcSign 计算 sign 校验字（字典序拼接 + &key=secret + MD5 小写 hex）。
func httpCalcSign(payload map[string]string, secret string) string {
	keys := make([]string, 0, len(payload))
	for k := range payload {
		if k == "sign" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+payload[k])
	}
	raw := strings.Join(parts, "&") + "&key=" + secret
	sum := md5.Sum([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// normalizeMAC 将常见 MAC 格式统一为小写冒号分隔（无法识别时原样小写返回）。
func normalizeMAC(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(raw)) {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') {
			b.WriteRune(r)
		}
	}
	h := b.String()
	if len(h) != 12 {
		return strings.ToLower(strings.TrimSpace(raw))
	}
	parts := make([]string, 6)
	for i := 0; i < 6; i++ {
		parts[i] = h[i*2 : i*2+2]
	}
	return strings.Join(parts, ":")
}

// framedIP 读取 Framed-IP-Address(8)，未携带或为 0.0.0.0 时返回空串。
func framedIP(p *radius.Packet) string {
	ip := rfc2865.FramedIPAddress_Get(p)
	if ip == nil || ip.To4() == nil || ip.IsUnspecified() {
		return ""
	}
	return ip.String()
}

// nasIP 读取 NAS-IP-Address(4)，未携带时回退全局配置 nas_ip。
func nasIP(p *radius.Packet, c *Config) string {
	if ip := rfc2865.NASIPAddress_Get(p); ip != nil && !ip.IsUnspecified() {
		return ip.String()
	}
	return c.NASIP
}
