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
	"context"
	"crypto/hmac"
	"crypto/md5"
	"fmt"
	"math"
	"net"
	"strconv"
	"time"

	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2866"
	"layeh.com/radius/rfc2869"

	"frps_helper/models"
	"frps_helper/pkg/logger"
)

// 上游代理转发：上游开关打开后，本机不再做本地设备认证，
// 而是把 NAS 的认证请求转发到上游并把响应原样回传；
// 记账请求转发的同时仍在本地落库（供展示与超时补发 Stop）。
//
// 关键点：NAS 与本机、本机与上游使用两套不同的共享密钥，
// 因此转发前必须用上游密钥重新加密 User-Password / 重算 Authenticator；
// 回传时再用本机密钥重新签名（radius.Response + Encode 自动处理）。

// upstreamAddr 拼接上游 host:port。
func upstreamAddr(server string, port int) string {
	return net.JoinHostPort(server, strconv.Itoa(port))
}

// passwordCandidate 解密 NAS User-Password 的候选共享密钥。
type passwordCandidate struct {
	source string
	secret string
}

// decryptPasswordRaw 按 RFC 2865 解密 User-Password，保留明文尾部的 0 填充。
// layeh 的 radius.UserPassword 会在首个 0 处截断，无法用来校验密钥是否正确。
func decryptPasswordRaw(attr radius.Attribute, secret, authenticator []byte) ([]byte, error) {
	if len(attr) < 16 || len(attr) > 128 || len(attr)%16 != 0 {
		return nil, fmt.Errorf("invalid user-password length (%d)", len(attr))
	}
	if len(secret) == 0 {
		return nil, fmt.Errorf("empty shared secret")
	}
	if len(authenticator) != 16 {
		return nil, fmt.Errorf("invalid request authenticator length (%d)", len(authenticator))
	}

	dec := make([]byte, len(attr))
	for i := 0; i < len(attr); i += 16 {
		h := md5.New()
		h.Write(secret)
		if i == 0 {
			h.Write(authenticator)
		} else {
			h.Write(attr[i-16 : i])
		}
		sum := h.Sum(nil)
		for j := 0; j < 16; j++ {
			dec[i+j] = attr[i+j] ^ sum[j]
		}
	}
	return dec, nil
}

// verifiedPassword 校验解密结果：必须在首个 0 处截断为可打印明文，且其后全为 0。
// 用错密钥解出的随机字节几乎不可能同时满足这两点，据此可靠识别密钥不匹配。
func verifiedPassword(dec []byte) ([]byte, bool) {
	for i, b := range dec {
		if b != 0 {
			continue
		}
		for _, rest := range dec[i:] {
			if rest != 0 {
				return nil, false
			}
		}
		if i == 0 {
			return nil, false // 空密码视为不可校验
		}
		for _, ch := range dec[:i] {
			if ch < 0x20 || ch > 0x7e {
				return nil, false
			}
		}
		return dec[:i], true
	}
	return nil, false // 无 0 填充：无法判定（可能恰好 16/32 字节的密码）
}

// secretCandidates 返回已知共享密钥（去重、按可信度排序）：
// 全局认证/记账密钥、上游共享密钥、设备表内所有非空密钥。
// 设备表兜底用于 NAS 未携带 NAS-Identifier（无法按设备取密钥）的场景，
// 既用于解出 PAP 密码，也用于确定响应签名密钥。
func (rs *RadiusServer) secretCandidates(c *Config) []passwordCandidate {
	var list []passwordCandidate
	seen := make(map[string]struct{}, 4)
	add := func(source, secret string) {
		if secret == "" {
			return
		}
		if _, ok := seen[secret]; ok {
			return
		}
		seen[secret] = struct{}{}
		list = append(list, passwordCandidate{source: source, secret: secret})
	}
	add("global-auth", c.AuthSecret)
	add("global-acct", c.AcctSecret)
	add("upstream", c.UpstreamSecret)

	rs.mu.Lock()
	resolver := rs.secretResolver
	rs.mu.Unlock()
	if resolver != nil {
		secrets, err := resolver.ListRadiusSecrets()
		if err != nil {
			logger.Warnf("[RADIUS] list device secrets for fallback failed: %v", err)
		}
		for _, s := range secrets {
			add("device", s)
		}
	}
	return list
}

// resolveProxyPassword 解密入站 User-Password，返回明文与命中的密钥来源。
//
// PAP 的 User-Password 必须用 NAS 与 frps_helper 之间的共享密钥解密后才能换用
// 上游密钥重新加密；若两侧密钥不一致，解出的会是随机字节，
// 直接转发会让上游收到"乱码密码"而认证失败（上游日志表现为
// User-Password = "\312G..."）。因此入站密钥解密无法通过 0 填充校验时，
// 依次尝试其它已知密钥，取第一个通过校验的候选并告警。
func (rs *RadiusServer) resolveProxyPassword(p *radius.Packet, c *Config) (plain []byte, present bool, source string) {
	attr, ok := p.Lookup(rfc2865.UserPassword_Type)
	if !ok {
		return nil, false, ""
	}

	// 1) 入站解析密钥（每设备密钥或全局回退密钥）
	if dec, err := decryptPasswordRaw(attr, p.Secret, p.Authenticator[:]); err == nil {
		if out, ok := verifiedPassword(dec); ok {
			return out, true, "inbound"
		}
	}
	// 入站密钥无法通过校验：先记录 layeh 的截断结果，作为最终兜底（保持原有行为）
	plain, _ = radius.UserPassword(attr, p.Secret, p.Authenticator[:])
	source = "inbound"

	// 2) 入站密钥解出乱码：NAS 与 frps_helper 的共享密钥不一致，尝试其它已知密钥
	for _, cand := range rs.secretCandidates(c) {
		dec, err := decryptPasswordRaw(attr, []byte(cand.secret), p.Authenticator[:])
		if err != nil {
			continue
		}
		out, ok := verifiedPassword(dec)
		if !ok {
			continue
		}
		logger.Warnf("[RADIUS] User-Password decrypted with %s secret, not the inbound "+
			"secret (NAS shared secret mismatch): user=%q nas_id=%q nas_ip=%s — "+
			"align the NAS shared secret with frps_helper to avoid this fallback",
			cand.source, rfc2865.UserName_GetString(p),
			rfc2865.NASIdentifier_GetString(p), rfc2865.NASIPAddress_Get(p).String())
		return out, true, cand.source
	}

	logger.Warnf("[RADIUS] User-Password cannot be verified with any known secret "+
		"(no 0 padding, or NAS secret mismatch): user=%q nas_id=%q nas_ip=%s — "+
		"check that the NAS shared secret matches the per-device/global secret in frps_helper",
		rfc2865.UserName_GetString(p), rfc2865.NASIdentifier_GetString(p),
		rfc2865.NASIPAddress_Get(p).String())
	return plain, true, source
}

// signMessageAuthenticator 用 secret 重算 Message-Authenticator（属性 80）。
//
// RFC 2869 §5.14：Message-Authenticator = HMAC-MD5(整个报文，MA 值置 0，共享密钥)。
// 报文头里的 Authenticator 取值分三种情况：
//   - Access-Request：随机值原样发送，直接参与 HMAC；
//   - 响应报文：计算 MA 时头里是"对应请求的 Authenticator"（layeh 的
//     p.Response 已填入），随后 Encode 再用它算出 Response Authenticator；
//   - Accounting-Request：Authenticator 由 Encode 以"16 字节 0 + 属性 + 密钥"
//     的 MD5 生成，故计算 MA 时头也必须置 0。
//
// 上游（FreeRADIUS 3.2+ / BlastRADIUS 加固）会校验该属性，直接丢弃或用本机
// 密钥计算都会导致报文被拒，或 User-Password 被当成未验签数据而不解密。
func signMessageAuthenticator(p *radius.Packet, secret []byte, zeroAuthenticator bool) error {
	if err := rfc2869.MessageAuthenticator_Set(p, make([]byte, 16)); err != nil {
		return err
	}
	wire, err := p.MarshalBinary()
	if err != nil {
		return err
	}
	if zeroAuthenticator {
		for i := 4; i < 20; i++ {
			wire[i] = 0
		}
	}
	h := hmac.New(md5.New, secret)
	h.Write(wire)
	return rfc2869.MessageAuthenticator_Set(p, h.Sum(nil))
}

// buildUpstreamRequest 复制入站报文属性并换用上游密钥重新构造请求：
//   - User-Password（属性 2）以已解密的明文 password 用上游密钥重新加密后写入；
//     记账报文例外：其 Authenticator 由 Encode 依据"零头 + 全部属性 + 密钥"的 MD5
//     生成，加密 User-Password 时无法得知最终值，写进去上游只会解出乱码，
//     且 RFC 2866 对记账包携带 User-Password 并无可用定义，故直接不转发；
//   - Message-Authenticator（属性 80）丢弃原值后按上游密钥重算，
//     否则上游验签失败（丢包或拒绝解密 User-Password）。
//   - nasIP 非空时，替换/追加 NAS-IP-Address（属性 4），用于 NAT/代理场景
//     向上游宣告正确的 NAS 地址。
func buildUpstreamRequest(code radius.Code, p *radius.Packet, secret string, password []byte, hasPassword bool, nasIP string) (*radius.Packet, error) {
	out := radius.New(code, []byte(secret))
	out.Identifier = p.Identifier

	hasMA := attrPresent(p, rfc2869.MessageAuthenticator_Type)

	for _, a := range p.Attributes {
		if a.Type == rfc2865.UserPassword_Type || a.Type == rfc2869.MessageAuthenticator_Type {
			continue
		}
		out.Add(a.Type, a.Attribute)
	}

	if nasIP != "" {
		if ip := net.ParseIP(nasIP); ip != nil && ip.To4() != nil {
			rfc2865.NASIPAddress_Set(out, ip)
		} else {
			logger.Warnf("[RADIUS] configured nas_ip %q is not a valid IPv4 address, keep original NAS-IP-Address", nasIP)
		}
	}

	if hasPassword && code != radius.CodeAccountingRequest {
		if err := rfc2865.UserPassword_Add(out, password); err != nil {
			return nil, fmt.Errorf("encrypt user-password for upstream: %w", err)
		}
	}
	if hasMA {
		if err := signMessageAuthenticator(out, []byte(secret), code == radius.CodeAccountingRequest); err != nil {
			return nil, fmt.Errorf("sign message-authenticator for upstream: %w", err)
		}
	}
	return out, nil
}

// copyReplyAttributes 把上游响应的属性复制到回传报文，跳过 Message-Authenticator
// （上游密钥算出，NAS 无法验证），并返回上游响应是否携带该属性。
func copyReplyAttributes(dst, src *radius.Packet) (srcHasMA bool) {
	for _, a := range src.Attributes {
		if a.Type == rfc2869.MessageAuthenticator_Type {
			srcHasMA = true
			continue
		}
		dst.Add(a.Type, a.Attribute)
	}
	return srcHasMA
}

// signReply 用 NAS 与本机之间的共享密钥给回传报文重算 Message-Authenticator。
// NAS 发起请求时带了 MA（BlastRADIUS 加固的客户端会校验响应），
// 或上游响应本身带了 MA 时，回包必须携带按本机密钥计算的有效 MA。
func signReply(reply, req *radius.Packet, upstreamHasMA bool) error {
	if !upstreamHasMA && !attrPresent(req, rfc2869.MessageAuthenticator_Type) {
		return nil
	}
	return signMessageAuthenticator(reply, req.Secret, false)
}

// exchangeUpstream 与上游交换一次请求（1 秒重传，受 ctx 超时约束）。
func exchangeUpstream(ctx context.Context, req *radius.Packet, addr string) (*radius.Packet, error) {
	cli := &radius.Client{Retry: time.Second, MaxPacketErrors: 10}
	return cli.Exchange(ctx, req, addr)
}

// proxyAuth 转发 Access-Request 并回传 Access-Accept/Reject/Challenge。
// 上游不可达时不回包（NAS 按自身超时重传），仅记录错误日志。
func (rs *RadiusServer) proxyAuth(w radius.ResponseWriter, p *radius.Packet) {
	c := rs.c()
	if c.UpstreamSecret == "" || c.UpstreamServer == "" {
		logger.Warnf("[RADIUS AUTH] upstream enabled but server/secret incomplete, reject request")
		w.Write(p.Response(radius.CodeAccessReject))
		return
	}
	addr := upstreamAddr(c.UpstreamServer, c.UpstreamAuthPort)

	password, hasPassword, pwSource := rs.resolveProxyPassword(p, c)
	req, err := buildUpstreamRequest(radius.CodeAccessRequest, p, c.UpstreamSecret, password, hasPassword, c.NASIP)
	if err != nil {
		logger.Errorf("[RADIUS AUTH] build upstream request failed: %v", err)
		w.Write(p.Response(radius.CodeAccessReject))
		return
	}

	ctx, cancel := context.WithTimeout(rs.ctx, time.Duration(c.AuthTimeout)*time.Second)
	defer cancel()

	logger.Infof("[RADIUS AUTH] proxy to upstream %s: user=%s id=%d password_source=%s(len=%d)",
		addr, rfc2865.UserName_GetString(p), p.Identifier, pwSource, len(password))

	resp, err := exchangeUpstream(ctx, req, addr)
	if err != nil {
		logger.Errorf("[RADIUS AUTH] upstream %s exchange failed: %v", addr, err)
		return
	}

	switch resp.Code {
	case radius.CodeAccessAccept, radius.CodeAccessReject, radius.CodeAccessChallenge:
	default:
		logger.Warnf("[RADIUS AUTH] unexpected upstream code %s, drop", resp.Code.String())
		return
	}

	reply := p.Response(resp.Code)
	upstreamHasMA := copyReplyAttributes(reply, resp)
	if err := signReply(reply, p, upstreamHasMA); err != nil {
		logger.Errorf("[RADIUS AUTH] sign reply message-authenticator failed: %v", err)
		return
	}
	if err := w.Write(reply); err != nil {
		logger.Errorf("[RADIUS AUTH] write upstream reply failed: %v", err)
		return
	}
	logger.Infof("[RADIUS AUTH] upstream result=%s id=%d", resp.Code.String(), p.Identifier)
}

// proxyAcct 转发 Accounting-Request，收到上游 Accounting-Response 后
// 以本机密钥签名回传给 NAS。上游不可达时不回包。
func (rs *RadiusServer) proxyAcct(w radius.ResponseWriter, p *radius.Packet) {
	c := rs.c()
	if c.UpstreamSecret == "" || c.UpstreamServer == "" {
		logger.Warnf("[RADIUS ACCT] upstream enabled but server/secret incomplete, drop request")
		return
	}
	addr := upstreamAddr(c.UpstreamServer, c.UpstreamAcctPort)

	password, hasPassword, pwSource := rs.resolveProxyPassword(p, c)
	req, err := buildUpstreamRequest(radius.CodeAccountingRequest, p, c.UpstreamSecret, password, hasPassword, c.NASIP)
	if err != nil {
		logger.Errorf("[RADIUS ACCT] build upstream request failed: %v", err)
		return
	}

	ctx, cancel := context.WithTimeout(rs.ctx, time.Duration(c.AcctTimeout)*time.Second)
	defer cancel()

	logger.Infof("[RADIUS ACCT] proxy to upstream %s: user=%s id=%d password_source=%s(len=%d)",
		addr, rfc2865.UserName_GetString(p), p.Identifier, pwSource, len(password))

	resp, err := exchangeUpstream(ctx, req, addr)
	if err != nil {
		logger.Errorf("[RADIUS ACCT] upstream %s exchange failed: %v", addr, err)
		return
	}
	if resp.Code != radius.CodeAccountingResponse {
		logger.Warnf("[RADIUS ACCT] unexpected upstream code %s, drop", resp.Code.String())
		return
	}

	reply := p.Response(radius.CodeAccountingResponse)
	upstreamHasMA := copyReplyAttributes(reply, resp)
	if err := signReply(reply, p, upstreamHasMA); err != nil {
		logger.Errorf("[RADIUS ACCT] sign reply message-authenticator failed: %v", err)
		return
	}
	if err := w.Write(reply); err != nil {
		logger.Errorf("[RADIUS ACCT] write upstream reply failed: %v", err)
		return
	}
	logger.Infof("[RADIUS ACCT] upstream accounting ok id=%d", p.Identifier)
}

// buildUpstreamStop 根据本地会话记录构造补发给上游的 Accounting Stop 报文。
// Start/Interim 已转发给上游，超时缺 Stop 时由本端补发，保证上游计费会话可闭合。
func buildUpstreamStop(sess *models.RadiusAcctSession, stopTime time.Time, secret string) (*radius.Packet, error) {
	p := radius.New(radius.CodeAccountingRequest, []byte(secret))

	if sess.Username != "" {
		if err := rfc2865.UserName_AddString(p, sess.Username); err != nil {
			return nil, fmt.Errorf("add user-name: %w", err)
		}
	}
	if sess.AcctSessionID != "" {
		if err := rfc2866.AcctSessionID_AddString(p, sess.AcctSessionID); err != nil {
			return nil, fmt.Errorf("add acct-session-id: %w", err)
		}
	}
	if err := rfc2866.AcctStatusType_Add(p, rfc2866.AcctStatusType_Value_Stop); err != nil {
		return nil, fmt.Errorf("add acct-status-type: %w", err)
	}

	// 优先按本地起始时间推算会话时长；起始时间缺失时回退 NAS 最后上报值
	secs := int64(stopTime.Sub(sess.AcctStartTime).Seconds())
	if sess.AcctStartTime.IsZero() || secs < 0 {
		secs = sess.AcctSessionTime
	}
	if secs > math.MaxUint32 {
		secs = math.MaxUint32
	}
	if err := rfc2866.AcctSessionTime_Add(p, rfc2866.AcctSessionTime(secs)); err != nil {
		return nil, fmt.Errorf("add acct-session-time: %w", err)
	}
	if err := addAcctOctets(p, sess.AcctInputOctets, sess.AcctOutputOctets); err != nil {
		return nil, err
	}
	if err := rfc2866.AcctTerminateCause_Add(p, rfc2866.AcctTerminateCause_Value_IdleTimeout); err != nil {
		return nil, fmt.Errorf("add acct-terminate-cause: %w", err)
	}
	if sess.NasIdentifier != "" {
		if err := rfc2865.NASIdentifier_AddString(p, sess.NasIdentifier); err != nil {
			return nil, fmt.Errorf("add nas-identifier: %w", err)
		}
	}
	if sess.CallingStationID != "" {
		if err := rfc2865.CallingStationID_AddString(p, sess.CallingStationID); err != nil {
			return nil, fmt.Errorf("add calling-station-id: %w", err)
		}
	}
	if sess.CalledStationID != "" {
		if err := rfc2865.CalledStationID_AddString(p, sess.CalledStationID); err != nil {
			return nil, fmt.Errorf("add called-station-id: %w", err)
		}
	}
	if ip := net.ParseIP(sess.FramedIPAddress); ip != nil && ip.To4() != nil {
		if err := rfc2865.FramedIPAddress_Add(p, ip); err != nil {
			return nil, fmt.Errorf("add framed-ip-address: %w", err)
		}
	}
	return p, nil
}

// addAcctOctets 写入上下行字节数（超过 4GB 时拆分为低 32 位 + Gigawords）
func addAcctOctets(p *radius.Packet, in, out int64) error {
	if in < 0 {
		in = 0
	}
	if out < 0 {
		out = 0
	}
	if err := rfc2866.AcctInputOctets_Add(p, rfc2866.AcctInputOctets(uint32(in))); err != nil {
		return fmt.Errorf("add acct-input-octets: %w", err)
	}
	if g := uint32(uint64(in) >> 32); g > 0 {
		if err := rfc2869.AcctInputGigawords_Add(p, rfc2869.AcctInputGigawords(g)); err != nil {
			return fmt.Errorf("add acct-input-gigawords: %w", err)
		}
	}
	if err := rfc2866.AcctOutputOctets_Add(p, rfc2866.AcctOutputOctets(uint32(out))); err != nil {
		return fmt.Errorf("add acct-output-octets: %w", err)
	}
	if g := uint32(uint64(out) >> 32); g > 0 {
		if err := rfc2869.AcctOutputGigawords_Add(p, rfc2869.AcctOutputGigawords(g)); err != nil {
			return fmt.Errorf("add acct-output-gigawords: %w", err)
		}
	}
	return nil
}

// sendTimeoutStop 会话超时后向上游补发 Accounting Stop（best effort：
// 上游不可达仅记日志，调用方随后仍会归档并删除本地会话）。
func (rs *RadiusServer) sendTimeoutStop(sess *models.RadiusAcctSession, stopTime time.Time) {
	c := rs.c()
	if c.EffectiveAuthSource() != AuthSourceRadius || !c.UpstreamStopOnTimeout {
		return
	}
	if c.UpstreamServer == "" || c.UpstreamSecret == "" {
		logger.Warnf("[RADIUS ACCT] timeout stop skipped (upstream incomplete): session=%s", sess.AcctSessionID)
		return
	}
	addr := upstreamAddr(c.UpstreamServer, c.UpstreamAcctPort)
	req, err := buildUpstreamStop(sess, stopTime, c.UpstreamSecret)
	if err != nil {
		logger.Errorf("[RADIUS ACCT] build timeout stop failed: session=%s err=%v", sess.AcctSessionID, err)
		return
	}

	ctx, cancel := context.WithTimeout(rs.ctx, time.Duration(c.AcctTimeout)*time.Second)
	defer cancel()

	logger.Infof("[RADIUS ACCT] session timeout, send Stop to upstream %s: user=%s session=%s",
		addr, sess.Username, sess.AcctSessionID)
	resp, err := exchangeUpstream(ctx, req, addr)
	if err != nil {
		logger.Errorf("[RADIUS ACCT] timeout stop to upstream %s failed: session=%s err=%v",
			addr, sess.AcctSessionID, err)
		return
	}
	if resp.Code != radius.CodeAccountingResponse {
		logger.Warnf("[RADIUS ACCT] timeout stop unexpected upstream code %s: session=%s",
			resp.Code.String(), sess.AcctSessionID)
		return
	}
	logger.Infof("[RADIUS ACCT] timeout stop accepted by upstream: session=%s", sess.AcctSessionID)
}
