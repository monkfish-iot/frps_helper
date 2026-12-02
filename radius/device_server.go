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
	"errors"
	"net"
	"sync"

	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2866"

	"frps_helper/pkg/logger"
)

// DeviceSecretResolver 按设备标识查询其独立 RADIUS 共享密钥。
// 设备在 Access-Request/Accounting-Request 中携带 NAS-Identifier（attr 32，
// 明文属性）= device_id；服务端据此查 devices 表取该设备的独立密钥。
// found=false 或返回空密钥时，调用方回退全局配置密钥（兼容老设备）。
type DeviceSecretResolver interface {
	GetRadiusSecretsByDeviceID(deviceID string) (authSecret, acctSecret string, found bool, err error)
	// ListRadiusSecrets 返回 devices 表中所有非空认证/记账密钥。
	// NAS 未携带 NAS-Identifier（或密钥与设备不匹配）时，逐个尝试已知密钥，
	// 确定 NAS 实际使用的共享密钥：既用于正确解出 PAP 密码，也用于给响应
	// 正确签名（密钥不一致时客户端会以 authenticator mismatch 丢弃响应）。
	ListRadiusSecrets() ([]string, error)
}

// secretKind 标识当前报文需要哪一类密钥。
type secretKind int

const (
	secretKindAuth secretKind = iota
	secretKindAcct
)

// udpResponseWriter 将响应报文写回来源地址。
type udpResponseWriter struct {
	name string // AUTH/ACCT，仅用于日志
	conn net.PacketConn
	addr net.Addr
}

func (w *udpResponseWriter) Write(packet *radius.Packet) error {
	encoded, err := packet.Encode()
	if err != nil {
		logger.Errorf("[RADIUS %s] reply encode failed -> %s code=%s: %v",
			w.name, w.addr.String(), packet.Code.String(), err)
		return err
	}
	n, err := w.conn.WriteTo(encoded, w.addr)
	if err != nil {
		logger.Errorf("[RADIUS %s] reply write failed -> %s code=%s: %v",
			w.name, w.addr.String(), packet.Code.String(), err)
		return err
	}
	logger.Infof("[RADIUS %s] reply %d bytes code=%s(%d) id=%d -> %s",
		w.name, n, packet.Code.String(), packet.Code, packet.Identifier,
		w.addr.String())
	logger.Debugf("[RADIUS %s] reply raw hex -> %s: %x",
		w.name, w.addr.String(), encoded)
	return nil
}

// udpRadiusServer 自管 UDP 接收循环，支持按 NAS-Identifier 动态选择共享密钥。
// layeh.com/radius 的 PacketServer.SecretSource 只能拿到远端地址、无法读取
// 报文属性，而 RADIUS 必须先知道密钥才能验签；NAS-Identifier 是不依赖密钥
// 即可读取的明文属性，因此这里先粗解析取设备标识、查到设备密钥后再正式
// 验签/解析（Access-Request 验签由库按 RFC 放行，User-Password 解密依赖
// 正确密钥；Accounting-Request 由 IsAuthenticRequest 强制 MD5 校验）。
type udpRadiusServer struct {
	name    string
	addr    string
	kind    secretKind
	handler radius.Handler
	conn    net.PacketConn
	wg      *sync.WaitGroup
	resolve func(deviceID string) (secret string)
	// candidates 返回所有已知共享密钥（全局配置 + devices 表）。
	// 仅在回退密钥验签失败时用于找出 NAS 实际使用的密钥。
	candidates func() []passwordCandidate

	fbMu     sync.RWMutex // 保护 fallback（运行时热更新全局密钥）
	fallback string       // 查不到设备密钥时回退的全局配置密钥

	reqMu     sync.Mutex
	inflight  map[requestKey]struct{}
	closed    chan struct{}
	closeOnce sync.Once
}

// setFallback 热更新回退密钥（Reconfigure 密钥变更时调用）
func (s *udpRadiusServer) setFallback(v string) {
	s.fbMu.Lock()
	s.fallback = v
	s.fbMu.Unlock()
}

// getFallback 读取当前回退密钥
func (s *udpRadiusServer) getFallback() string {
	s.fbMu.RLock()
	defer s.fbMu.RUnlock()
	return s.fallback
}

type requestKey struct {
	ip         string
	identifier byte
}

func (s *udpRadiusServer) listenAndServe() error {
	conn, err := net.ListenPacket("udp", s.addr)
	if err != nil {
		return err
	}
	s.conn = conn
	s.closed = make(chan struct{})
	s.inflight = make(map[requestKey]struct{})

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.serve()
	}()
	return nil
}

func (s *udpRadiusServer) serve() {
	var buff [radius.MaxPacketLength]byte
	for {
		n, remoteAddr, err := s.conn.ReadFrom(buff[:])
		if err != nil {
			select {
			case <-s.closed:
				return
			default:
			}
			var ne net.Error
			if errors.As(err, &ne) && !ne.Temporary() {
				logger.Errorf("[RADIUS %s] listener error: %v", s.name, err)
				return
			}
			logger.Warnf("[RADIUS %s] read packet error: %v", s.name, err)
			continue
		}

		/* 收报第一现场：任何成功从 socket 读出的数据报（含短包/畸形包）
		 * 都先无条件打印长度、来源与原始 hex，再进入后续解析。
		 * 若 tcpdump 可见但本日志不出现，说明报文在内核层被丢弃
		 * （iptables/nftables/conntrack），应用根本未收到。 */
		raw := make([]byte, n)
		copy(raw, buff[:n])

		logger.Infof("[RADIUS %s] recv %d bytes from %s",
			s.name, n, remoteAddr.String())
		logger.Debugf("[RADIUS %s] raw hex from %s: %x",
			s.name, remoteAddr.String(), raw)

		/* RADIUS 报文最小 20 字节（Code+ID+Len+Authenticator） */
		if n < 20 {
			logger.Warnf("[RADIUS %s] drop: short packet %d bytes from %s "+
				"(hex above, need >=20)", s.name, n, remoteAddr.String())
			continue
		}

		/* 收报入口日志：不依赖密钥即可读 Code/Identifier */
		logger.Infof("[RADIUS %s] recv code=%s(%d) id=%d from %s",
			s.name, radius.Code(raw[0]).String(), raw[0], raw[1],
			remoteAddr.String())

		s.wg.Add(1)
		go func(raw []byte, remoteAddr net.Addr) {
			defer s.wg.Done()
			s.handlePacket(raw, remoteAddr)
		}(raw, remoteAddr)
	}
}

func (s *udpRadiusServer) handlePacket(raw []byte, remoteAddr net.Addr) {
	src := remoteAddr.String()

	// 1) 粗解析（nil 密钥即可解析 TLV 属性），取明文 NAS-Identifier
	prelim, err := radius.Parse(raw, nil)
	if err != nil {
		logger.Warnf("[RADIUS %s] drop: prelim parse failed from %s: %v",
			s.name, src, err)
		return
	}
	deviceID := rfc2865.NASIdentifier_GetString(prelim)
	nasIP := rfc2865.NASIPAddress_Get(prelim).String()
	userName := rfc2865.UserName_GetString(prelim)
	hasUserPassword := attrPresent(prelim, rfc2865.UserPassword_Type)
	hasAcctStatus := attrPresent(prelim, rfc2866.AcctStatusType_Type)

	logger.Infof("[RADIUS %s] step1 prelim-parse ok from %s: code=%s id=%d "+
		"attr_types=%v nas_identifier=%q nas_ip=%s user_name=%q "+
		"user_password_present=%v acct_status_present=%v",
		s.name, src, prelim.Code.String(), prelim.Identifier,
		attrTypeList(prelim), deviceID, nasIP, userName,
		hasUserPassword, hasAcctStatus)

	// 2) 按设备标识解析独立密钥；取不到则回退全局配置密钥
	secret := s.getFallback()
	secretSource := "global-fallback"
	switch {
	case s.resolve == nil:
		logger.Debugf("[RADIUS %s] step2 secret resolver not installed, "+
			"use global fallback (len=%d)", s.name, len(secret))
	case deviceID == "":
		logger.Warnf("[RADIUS %s] step2 NAS-Identifier(attr32) missing, "+
			"cannot pick per-device secret, use global fallback "+
			"(len=%d) from %s", s.name, len(secret), src)
	default:
		if devSecret := s.resolve(deviceID); devSecret != "" {
			secret = devSecret
			secretSource = "per-device"
			logger.Debugf("[RADIUS %s] step2 per-device secret hit: "+
				"device_id=%q secret_len=%d", s.name, deviceID, len(devSecret))
		} else {
			logger.Debugf("[RADIUS %s] step2 per-device secret miss: "+
				"device_id=%q, use global fallback (len=%d)",
				s.name, deviceID, len(secret))
		}
	}
	if secret == "" {
		/* 当前最常见的丢包点：全局 auth_secret 为空且该 NAS-Identifier
		 * 在 devices 表无独立密钥（设备未 join 或未生成密钥）。
		 * 不回任何 RADIUS 响应，NAS 侧表现为重传直到超时。 */
		logger.Warnf("[RADIUS %s] drop: no secret resolved "+
			"(global secret empty and no per-device secret), "+
			"device_id=%q user_name=%q from %s — check radius "+
			"auth_secret in config.yaml and device join state",
			s.name, deviceID, userName, src)
		return
	}

	// 3) 用最终密钥验签（记账包强制校验）后正式解析。
	//    Access-Request 的 Request Authenticator 由 NAS 随机生成，库的
	//    IsAuthenticRequest 对其恒真；但响应会用 p.Secret 重新计算
	//    Response Authenticator，密钥不一致时 NAS 会以 mismatch 丢弃响应
	//    （本次故障：回退全局密钥 17 字节，NAS 实际使用设备密钥 24 字节）。
	//    因此这里按已知密钥逐个验证，采用真正匹配的那个。
	if !verifyRequestSecret(prelim, raw, secret) {
		if adopted, candSource, ok := s.detectRequestSecret(prelim, raw, secret); ok {
			logger.Warnf("[RADIUS %s] request does not match %s secret, "+
				"adopt %s secret (len=%d) for parsing and response signing "+
				"(device_id=%q user_name=%q from %s) — align the NAS shared "+
				"secret with frps_helper to remove this fallback",
				s.name, secretSource, candSource, len(adopted), deviceID, userName, src)
			secret = adopted
			secretSource = candSource
		} else if prelim.Code != radius.CodeAccessRequest {
			/* Accounting-Request 等无法验签则无法解析/签名，只能丢弃 */
			logger.Warnf("[RADIUS %s] drop: authenticator mismatch with %s "+
				"secret, device_id=%q from %s — NAS side is using a "+
				"different shared secret",
				s.name, secretSource, deviceID, src)
			return
		} else {
			/* 恰好 16/32 字节且无 0 填充的 PAP 密码无法校验：保守放行，
			 * 避免误拒合法报文（响应仍用该密钥签名） */
			logger.Warnf("[RADIUS %s] cannot verify Access-Request secret (%s, len=%d) "+
				"from %s: no 0 padding or secret mismatch, proceed anyway",
				s.name, secretSource, len(secret), src)
		}
	}
	packet, err := radius.Parse(raw, []byte(secret))
	if err != nil {
		logger.Warnf("[RADIUS %s] drop: parse failed from %s: %v",
			s.name, src, err)
		return
	}
	logger.Debugf("[RADIUS %s] step3 authenticator ok, packet parsed "+
		"with %s secret", s.name, secretSource)

	// 4) 同源同 identifier 去重（RADIUS 重传）
	key := requestKey{ip: src, identifier: packet.Identifier}
	s.reqMu.Lock()
	if _, ok := s.inflight[key]; ok {
		s.reqMu.Unlock()
		logger.Warnf("[RADIUS %s] drop: duplicate in-flight request "+
			"from %s id=%d (RADIUS retransmit)", s.name, src, packet.Identifier)
		return
	}
	s.inflight[key] = struct{}{}
	s.reqMu.Unlock()
	defer func() {
		s.reqMu.Lock()
		delete(s.inflight, key)
		s.reqMu.Unlock()
	}()

	// 5) 派发到业务处理器
	logger.Infof("[RADIUS %s] step5 dispatch to handler: code=%s id=%d "+
		"device_id=%q secret=%s(%d bytes) from %s",
		s.name, packet.Code.String(), packet.Identifier,
		deviceID, secretSource, len(secret), src)

	req := &radius.Request{
		LocalAddr:  s.conn.LocalAddr(),
		RemoteAddr: remoteAddr,
		Packet:     packet,
	}
	w := &udpResponseWriter{name: s.name, conn: s.conn, addr: remoteAddr}
	s.handler.ServeRADIUS(w, req)
}

/* verifyRequestSecret 判断 secret 是否是该报文的共享密钥：
 *   - Accounting-Request 等带 MD5 Request Authenticator 的报文直接验签；
 *   - Access-Request 的 Authenticator 是 NAS 随机值，只能用 User-Password
 *     解密结果（首个 0 之后全为 0、之前为可打印 ASCII）判断；
 *   - 未携带 User-Password（如 CHAP）或密码恰好 16/32 字节无填充时无法判定，
 *     返回 true 以免误拒。 */
func verifyRequestSecret(prelim *radius.Packet, raw []byte, secret string) bool {
	if prelim.Code != radius.CodeAccessRequest {
		return radius.IsAuthenticRequest(raw, []byte(secret))
	}
	attr, ok := prelim.Lookup(rfc2865.UserPassword_Type)
	if !ok {
		return true
	}
	dec, err := decryptPasswordRaw(attr, []byte(secret), prelim.Authenticator[:])
	if err != nil {
		return false
	}
	_, ok = verifiedPassword(dec)
	return ok
}

/* detectRequestSecret 在已知密钥中找出与 NAS 实际一致的那个（跳过当前密钥）。
 * 命中后可保证响应 Authenticator 由正确密钥签算，客户端才会接受响应。 */
func (s *udpRadiusServer) detectRequestSecret(prelim *radius.Packet, raw []byte, current string) (secret, source string, ok bool) {
	if s.candidates == nil {
		return "", "", false
	}
	for _, cand := range s.candidates() {
		if cand.secret == current {
			continue
		}
		if verifyRequestSecret(prelim, raw, cand.secret) {
			return cand.secret, cand.source, true
		}
	}
	return "", "", false
}

/* attrTypeList 汇总报文携带的属性类型编号，供流程日志使用 */
func attrTypeList(p *radius.Packet) []int {
	types := make([]int, 0, len(p.Attributes))
	for _, a := range p.Attributes {
		types = append(types, int(a.Type))
	}
	return types
}

/* attrPresent 判断报文是否携带指定属性（layeh/radius 的 Attributes 为切片） */
func attrPresent(p *radius.Packet, t radius.Type) bool {
	for _, a := range p.Attributes {
		if a.Type == t {
			return true
		}
	}
	return false
}

func (s *udpRadiusServer) shutdown() {
	s.closeOnce.Do(func() {
		close(s.closed)
		if s.conn != nil {
			s.conn.Close()
		}
	})
}

// resolveDeviceSecret 返回按设备标识取指定类别密钥的闭包；resolver 为 nil 时
// 所有报文回退全局密钥。
func (rs *RadiusServer) resolveDeviceSecret(kind secretKind) func(string) string {
	return func(deviceID string) string {
		rs.mu.Lock()
		resolver := rs.secretResolver
		rs.mu.Unlock()
		if resolver == nil {
			return ""
		}
		authSec, acctSec, found, err := resolver.GetRadiusSecretsByDeviceID(deviceID)
		if err != nil {
			logger.Warnf("[RADIUS] lookup per-device secret failed: device_id=%s err=%v",
				deviceID, err)
			return ""
		}
		if !found {
			return ""
		}
		if kind == secretKindAcct {
			return acctSec
		}
		return authSec
	}
}
