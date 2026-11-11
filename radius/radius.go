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

// Package radius 提供 RADIUS 服务器功能（NAS 设备认证 + 记账会话记录）。
// 移植自 cloud_ac/frps_helper 的 RADIUS 扩展，去除多租户用户级认证与订单计费，
// 仅保留设备级认证（devices 表 + CA 解密比对）与纯记账（会话记录/归档）。
package radius

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"

	"frps_helper/config"
	"frps_helper/models"
	"frps_helper/pkg/logger"
)

// Config RADIUS 扩展运行时配置（与 config.RadiusConfig 解耦，不含宣告字段）
type Config struct {
	// 两个独立开关：认证服务、记账服务
	AuthEnable bool
	AcctEnable bool

	AuthListenAddr      string
	AuthListenPort      int
	AcctListenAddr      string
	AcctListenPort      int
	AuthSecret          string
	AcctSecret          string
	AuthTimeout         int
	AcctTimeout         int
	AcctSessionTimeout  int
	AcctCleanupInterval int

	// 认证源：local（本地设备凭证，默认）| radius | ldap | http
	AuthSource string

	// 上游 RADIUS 代理转发（auth_source=radius）
	UpstreamServer   string
	UpstreamAuthPort int
	UpstreamAcctPort int
	UpstreamSecret   string

	// 会话超时不再收到 Interim-Update 时，是否向上游发送 Accounting Stop
	UpstreamStopOnTimeout bool

	// LDAP/AD（auth_source=ldap）：search-then-bind
	LDAPServer       string
	LDAPPort         int
	LDAPBindDN       string
	LDAPBindPassword string
	LDAPBaseDN       string
	LDAPUserFilter   string
	LDAPTimeout      int
	LDAPUseTLS       bool

	// HTTP(S)（auth_source=http）
	HTTPAuthURL      string
	HTTPAcctURL      string
	HTTPPasswordType string
	HTTPSharedSecret string
	HTTPTimeout      int
	HTTPTLSVerify    bool

	// 转发时强制写入的 NAS-IP-Address（属性 4）。
	// 非空时替换/追加收到报文中的 NAS-IP-Address。
	NASIP string
}

// 认证源取值（设备 RADIUS 接入时的处理方式）。
const (
	AuthSourceDevice = "device" // 设备凭证：按 devices.user_name + CA 解密（原 local 分支逻辑）
	AuthSourceLocal  = "local"  // 本地用户：按 local_users 表 + CA 解密（新增）
	AuthSourceRadius = "radius" // 转发上游 RADIUS
	AuthSourceLDAP   = "ldap"   // 转发 LDAP/AD
	AuthSourceHTTP   = "http"   // 转发 HTTP(S)
)

// EffectiveAuthSource 返回归一化后的认证源（未知值回退 device）。
// device 是最贴近初始行为的默认：设备发 RADIUS 过来默认就按设备凭证校验。
func (c *Config) EffectiveAuthSource() string {
	switch c.AuthSource {
	case AuthSourceLocal, AuthSourceRadius, AuthSourceLDAP, AuthSourceHTTP:
		return c.AuthSource
	default:
		return AuthSourceDevice
	}
}

// DeviceAuthenticator 提供 NAS 设备凭证查询能力（由 main.go 装配实现）
type DeviceAuthenticator interface {
	// GetDeviceByUserName 按 user_name 查询设备（未找到时 found=false, err=nil）
	GetDeviceByUserName(userName string) (*models.Device, bool, error)
}

// LocalUserRepository 本地 RADIUS 用户查询与登录日志写入（auth_source=local 时使用）。
type LocalUserRepository interface {
	// GetByUsername 按用户名查本地用户（未找到时 found=false, err=nil）
	GetByUsername(username string) (*models.LocalUser, bool, error)
	// TouchLastLogin 更新本地用户最后登录时间与来源 IP
	TouchLastLogin(id uint, ip string) error
	// AddLoginLog 写一条登录日志（成功/失败均记录）
	AddLoginLog(log *models.LocalUserLoginLog) error
}

// RadiusServer RADIUS 扩展实例。
// 生命周期操作（Start/Stop/Reconfigure）由 opsMu 串行化；
// 运行时配置整体存放于 atomic.Pointer，热路径读取无锁。
type RadiusServer struct {
	opsMu sync.Mutex             // 串行化 Start/Stop/Reconfigure
	mu    sync.Mutex             // 保护 running/authUdp/acctUdp/ctx 状态字段
	cfg   atomic.Pointer[Config] // 运行时配置（整体替换）

	parentCtx context.Context
	ctx       context.Context
	cancel    context.CancelFunc
	running   bool
	authUdp   *udpRadiusServer
	acctUdp   *udpRadiusServer
	wg        sync.WaitGroup

	deviceAuth     DeviceAuthenticator
	localRepo      LocalUserRepository
	acctRepo       AcctRepository
	secretResolver DeviceSecretResolver // 可选：按 NAS-Identifier 查每设备独立密钥
}

// c 读取当前运行时配置快照
func (rs *RadiusServer) c() *Config { return rs.cfg.Load() }

// normalizeRadiusConfig 填充默认值并转换为运行时配置
func normalizeRadiusConfig(cfg config.RadiusConfig) Config {
	c := Config{
		AuthEnable:          cfg.AuthEnable,
		AcctEnable:          cfg.AcctEnable,
		AuthListenAddr:      cfg.AuthListenAddr,
		AuthListenPort:      cfg.AuthListenPort,
		AcctListenAddr:      cfg.AcctListenAddr,
		AcctListenPort:      cfg.AcctListenPort,
		AuthSecret:          cfg.AuthSecret,
		AcctSecret:          cfg.AcctSecret,
		AuthTimeout:         cfg.AuthTimeout,
		AcctTimeout:         cfg.AcctTimeout,
		AcctSessionTimeout:  cfg.AcctSessionTimeout,
		AcctCleanupInterval: cfg.AcctCleanupInterval,
		AuthSource:          cfg.AuthSource,
		UpstreamServer:      cfg.UpstreamServer,
		UpstreamAuthPort:    cfg.UpstreamAuthPort,
		UpstreamAcctPort:    cfg.UpstreamAcctPort,
		UpstreamSecret:      cfg.UpstreamSecret,

		UpstreamStopOnTimeout: cfg.UpstreamStopOnTimeoutVal(),

		LDAPServer:       cfg.LDAPServer,
		LDAPPort:         cfg.LDAPPort,
		LDAPBindDN:       cfg.LDAPBindDN,
		LDAPBindPassword: cfg.LDAPBindPassword,
		LDAPBaseDN:       cfg.LDAPBaseDN,
		LDAPUserFilter:   cfg.LDAPUserFilter,
		LDAPTimeout:      cfg.LDAPTimeout,
		LDAPUseTLS:       cfg.LDAPUseTLS,

		HTTPAuthURL:      cfg.HTTPAuthURL,
		HTTPAcctURL:      cfg.HTTPAcctURL,
		HTTPPasswordType: cfg.HTTPPasswordType,
		HTTPSharedSecret: cfg.HTTPSharedSecret,
		HTTPTimeout:      cfg.HTTPTimeout,
		HTTPTLSVerify:    cfg.HTTPTLSVerify,

		NASIP: cfg.NASIP,
	}
	// 认证源归一化：非法值回退 device
	switch c.AuthSource {
	case AuthSourceDevice, AuthSourceLocal, AuthSourceRadius, AuthSourceLDAP, AuthSourceHTTP:
	default:
		c.AuthSource = AuthSourceDevice
	}
	if c.AuthListenAddr == "" {
		c.AuthListenAddr = "0.0.0.0"
	}
	if c.AcctListenAddr == "" {
		c.AcctListenAddr = "0.0.0.0"
	}
	if c.AuthListenPort == 0 {
		c.AuthListenPort = 8812
	}
	if c.AcctListenPort == 0 {
		c.AcctListenPort = 8813
	}
	if c.AuthTimeout == 0 {
		c.AuthTimeout = 10
	}
	if c.AcctTimeout == 0 {
		c.AcctTimeout = 10
	}
	if c.AcctSessionTimeout == 0 {
		c.AcctSessionTimeout = 600
	}
	if c.AcctCleanupInterval == 0 {
		c.AcctCleanupInterval = 60
	}
	if c.UpstreamAuthPort == 0 {
		c.UpstreamAuthPort = 1812
	}
	if c.UpstreamAcctPort == 0 {
		c.UpstreamAcctPort = 1813
	}
	if c.LDAPPort == 0 {
		c.LDAPPort = 389
	}
	if c.LDAPUserFilter == "" {
		c.LDAPUserFilter = "(uid=%s)"
	}
	if c.LDAPTimeout == 0 {
		c.LDAPTimeout = 5
	}
	if c.HTTPTimeout == 0 {
		c.HTTPTimeout = 5
	}
	if c.HTTPPasswordType != "md5" {
		c.HTTPPasswordType = "plain"
	}
	return c
}

// New 创建 RADIUS 扩展实例
func New(cfg config.RadiusConfig) *RadiusServer {
	rs := &RadiusServer{}
	n := normalizeRadiusConfig(cfg)
	rs.cfg.Store(&n)
	return rs
}

// SetDeviceAuthenticator 注入设备凭证查询依赖（main.go 启动前调用）
func (rs *RadiusServer) SetDeviceAuthenticator(a DeviceAuthenticator) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.deviceAuth = a
}

// SetLocalUserRepo 注入本地用户查询与登录日志依赖（main.go 启动前调用）。
// auth_source=local 时必需；不注入则 local 分支一律 Access-Reject。
func (rs *RadiusServer) SetLocalUserRepo(r LocalUserRepository) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.localRepo = r
}

// SetAcctRepo 注入记账数据访问层（main.go 启动前调用）
func (rs *RadiusServer) SetAcctRepo(r AcctRepository) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.acctRepo = r
}

// SetDeviceSecretResolver 注入每设备 RADIUS 密钥查询依赖（main.go 启动前调用）。
// 不注入时所有报文回退全局配置密钥。
func (rs *RadiusServer) SetDeviceSecretResolver(r DeviceSecretResolver) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.secretResolver = r
}

// Name 返回扩展名称
func (rs *RadiusServer) Name() string { return "radius" }

// Start 启动 RADIUS 服务（认证与记账按各自开关独立启动）
func (rs *RadiusServer) Start(ctx context.Context) error {
	rs.opsMu.Lock()
	defer rs.opsMu.Unlock()

	rs.mu.Lock()
	rs.parentCtx = ctx
	rs.mu.Unlock()
	return rs.startServices(ctx)
}

// Reconfigure 运行时更新配置：
//   - 仅密钥/超时类变化：热生效（更新配置快照与 UDP 服务回退密钥）；
//   - 开关或监听地址/端口变化：整体重启服务（先停后起）。
func (rs *RadiusServer) Reconfigure(cfg config.RadiusConfig) error {
	rs.opsMu.Lock()
	defer rs.opsMu.Unlock()

	next := normalizeRadiusConfig(cfg)
	cur := rs.c()
	needRestart := cur.AuthEnable != next.AuthEnable ||
		cur.AcctEnable != next.AcctEnable ||
		cur.AuthListenAddr != next.AuthListenAddr || cur.AuthListenPort != next.AuthListenPort ||
		cur.AcctListenAddr != next.AcctListenAddr || cur.AcctListenPort != next.AcctListenPort

	if !needRestart {
		rs.cfg.Store(&next)
		if u := rs.authUdp; u != nil {
			u.setFallback(next.AuthSecret)
		}
		if u := rs.acctUdp; u != nil {
			u.setFallback(acctFallbackSecret(&next))
		}
		logger.Infof("[RADIUS] reconfigured (hot): auth=%v acct=%v", next.AuthEnable, next.AcctEnable)
		return nil
	}

	logger.Infof("[RADIUS] reconfigure requires restart: "+
		"auth=%v(%s:%d) acct=%v(%s:%d) -> auth=%v(%s:%d) acct=%v(%s:%d)",
		cur.AuthEnable, cur.AuthListenAddr, cur.AuthListenPort,
		cur.AcctEnable, cur.AcctListenAddr, cur.AcctListenPort,
		next.AuthEnable, next.AuthListenAddr, next.AuthListenPort,
		next.AcctEnable, next.AcctListenAddr, next.AcctListenPort)
	rs.stopServices()
	rs.cfg.Store(&next)
	parent := rs.parentCtx
	if parent == nil {
		parent = context.Background()
	}
	return rs.startServices(parent)
}

// startServices 按当前配置启动服务（opsMu 持有者调用）
func (rs *RadiusServer) startServices(ctx context.Context) error {
	c := rs.c()
	if !c.AuthEnable && !c.AcctEnable {
		logger.Info("[RADIUS] both auth and acct disabled, skip start")
		return nil
	}

	if c.AuthEnable && c.AuthSecret == "" {
		logger.Warn("[RADIUS] auth_secret is empty, auth requests will be rejected")
	}

	rs.mu.Lock()
	rs.ctx, rs.cancel = context.WithCancel(ctx)
	rs.running = true
	rs.mu.Unlock()

	// 启动认证服务
	if c.AuthEnable {
		if err := rs.startAuthService(); err != nil {
			return fmt.Errorf("start auth service: %w", err)
		}
	}

	// 启动记账服务
	if c.AcctEnable {
		if err := rs.startAcctService(); err != nil {
			return fmt.Errorf("start acct service: %w", err)
		}
	}

	logger.Infof("[RADIUS] started: auth=%v(%s:%d) acct=%v(%s:%d)",
		c.AuthEnable, c.AuthListenAddr, c.AuthListenPort,
		c.AcctEnable, c.AcctListenAddr, c.AcctListenPort)
	return nil
}

// Stop 停止 RADIUS 服务
func (rs *RadiusServer) Stop() error {
	rs.opsMu.Lock()
	defer rs.opsMu.Unlock()
	rs.stopServices()
	return nil
}

// stopServices 停止全部服务与后台任务（不获取 opsMu，调用方持有）。
// 注意：不得在持有 rs.mu 时 wg.Wait()，否则在途报文处理协程取
// resolver 锁时会与等待形成死锁。
func (rs *RadiusServer) stopServices() {
	if rs.cancel != nil {
		rs.cancel()
	}
	rs.mu.Lock()
	authUdp, acctUdp := rs.authUdp, rs.acctUdp
	rs.mu.Unlock()

	if authUdp != nil {
		authUdp.shutdown()
	}
	if acctUdp != nil {
		acctUdp.shutdown()
	}
	rs.wg.Wait()

	rs.mu.Lock()
	rs.running = false
	rs.authUdp = nil
	rs.acctUdp = nil
	rs.mu.Unlock()

	logger.Info("[RADIUS] stopped")
}

// Running 返回运行状态
func (rs *RadiusServer) Running() bool {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return rs.running
}

// Info 返回运行状态信息
func (rs *RadiusServer) Info() map[string]interface{} {
	c := rs.c()
	rs.mu.Lock()
	running := rs.running
	rs.mu.Unlock()
	return map[string]interface{}{
		"running":      running,
		"auth_enabled": c.AuthEnable,
		"acct_enabled": c.AcctEnable,
		"auth_source":  c.EffectiveAuthSource(),
		"auth_addr":    fmt.Sprintf("%s:%d", c.AuthListenAddr, c.AuthListenPort),
		"acct_addr":    fmt.Sprintf("%s:%d", c.AcctListenAddr, c.AcctListenPort),
	}
}

// acctFallbackSecret 记账回退密钥：acct_secret 留空时回退 auth_secret
func acctFallbackSecret(c *Config) string {
	if c.AcctSecret != "" {
		return c.AcctSecret
	}
	return c.AuthSecret
}
