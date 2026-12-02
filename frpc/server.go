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

package frpc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"frps_helper/api"
	"frps_helper/internal/metrics"
	"frps_helper/models"
	"frps_helper/pkg/ca"
	"frps_helper/pkg/certmgr"
	"frps_helper/pkg/logger"
	"frps_helper/pkg/util"
	"frps_helper/wifiagent"

	"gorm.io/gorm"
)

// Config FRPC 服务配置
type Config struct {
	Enable          bool
	AutoRegister    bool
	Port            int // FRPS 认证 HTTP 端口
	FrpsAdmin       string
	FrpsPassword    string
	FrpsPort        int
	FrpsAdminAddr   string // FRPS dashboard 地址（状态接口聚合用）
	Version         string // 进程版本号（状态接口展示）
	DevicePort      int    // 设备管理 HTTPS 端口
	ManagePort      int    // 独立管理 HTTPS 端口
	ManageBind      string
	ManageWhitelist []string
	AuthBind        string
	AuthWhitelist   []string
	CredentialQuery bool
	CredentialToken string

	// MultitenantEnabled 多租户开关（multitenant.enabled）。关闭时行为与开源版一致：
	// 设备写入恒为 "default"，北向查询忽略租户参数，租户绑定接口不注册。
	MultitenantEnabled bool
	DeviceTLS          bool
	DeviceCertFile     string
	DeviceKeyFile      string

	// 双向认证（方案 D 公钥钉扎）：join/status/auth 请求验签 + 响应签名
	MutualAuth       bool
	MutualAuthWindow int
	ServerCertFile   string
	ServerKeyFile    string

	XfrpcServerAddr string
	XfrpcServerPort int
	StatusInterval  int
	SessionTTL      int
	OfflineTimeout  int // 心跳超时阈值（秒），超时标记离线

	// 随 join/status 响应下发的时钟与时区信息（不参与签名原文）
	TZIANA     string   // IANA 时区名
	TZPosix    string   // POSIX TZ 串
	NTPServers []string // NTP 服务器列表

	// 随 join 下发的每设备 RADIUS 对接参数（已做缺省回退）
	RadiusAuthEnabled        bool   // RADIUS 认证服务开关（auth_enable）
	RadiusAcctEnabled        bool   // RADIUS 记账服务开关（acct_enable）
	RadiusAdvertisedServer   string // 宣告服务器地址（已回退 xfrpc_server_addr）
	RadiusAdvertisedAuthPort int    // 宣告认证端口（已回退监听端口）
	RadiusAdvertisedAcctPort int    // 宣告记账端口（已回退监听端口）

	// 遥测告警引擎（wifiagent 遥测阈值评估 + webhook 通知）
	AlertEnabled  bool
	AlertWebhooks []string
	AlertLLM      wifiagent.LLMConfig // LLM 告警分析（OpenAI 兼容接口）
}

func (c Config) SessionTTLVal() int {
	if c.SessionTTL > 0 {
		return c.SessionTTL
	}
	if c.StatusInterval <= 0 {
		return defaultSessionTTL
	}
	return c.StatusInterval * 3
}

// OfflineTimeoutVal 返回离线判定阈值（秒）。
// 未配置时取 SessionTTLVal，即与内存会话过期保持一致。
func (c Config) OfflineTimeoutVal() int {
	if c.OfflineTimeout > 0 {
		return c.OfflineTimeout
	}
	return c.SessionTTLVal()
}

// defaultMutualAuthWindow 双向认证时间戳容差默认值（秒）
const defaultMutualAuthWindow = 300

// MutualAuthWindowVal 返回双向认证时间戳容差秒数，未配置时回退默认 300。
func (c Config) MutualAuthWindowVal() int {
	if c.MutualAuthWindow > 0 {
		return c.MutualAuthWindow
	}
	return defaultMutualAuthWindow
}

// 下发设备的默认时区与 NTP 列表（未配置时使用）
const (
	defaultTZIANA  = "Asia/Shanghai"
	defaultTZPosix = "CST-8"
)

var defaultNTPServers = []string{"ntp.aliyun.com", "cn.pool.ntp.org"}

// TZIANAVal 返回下发的 IANA 时区，未配置时回退 Asia/Shanghai。
func (c Config) TZIANAVal() string {
	if s := strings.TrimSpace(c.TZIANA); s != "" {
		return s
	}
	return defaultTZIANA
}

// TZPosixVal 返回下发的 POSIX 时区串，未配置时回退 CST-8。
func (c Config) TZPosixVal() string {
	if s := strings.TrimSpace(c.TZPosix); s != "" {
		return s
	}
	return defaultTZPosix
}

// NTPServersVal 返回下发的 NTP 服务器列表，未配置时回退内置默认值。
func (c Config) NTPServersVal() []string {
	var out []string
	for _, s := range c.NTPServers {
		if v := strings.TrimSpace(s); v != "" {
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		return append([]string(nil), defaultNTPServers...)
	}
	return out
}

// Server FRPC 服务，包含 FRPS 认证和设备管理两个 HTTP 服务器
type Server struct {
	config            Config
	db                *gorm.DB
	mgr               *manager
	authServer        *http.Server
	deviceServer      *http.Server
	manageServer      *http.Server
	deviceCleanupStop chan struct{}
	joinLimiter       *joinRateLimiter
	mu                sync.Mutex
	cfgMu             sync.RWMutex // 保护运行时可变配置（auto_register、radius 宣告等）
	running           bool
	startedAt         time.Time // 进程启动时间（状态接口展示运行时长）

	// RADIUS 扩展运行时控制器（main.go 注入，可为 nil）
	radiusCtl RadiusController

	// 设备在线上报器（main.go 注入，可为 nil；class=1 仅 update/stop）
	deviceReporter DeviceReporter

	// 证书管理：6999/7443 共用 TLS 证书热替换 + 各槽位来源展示 + 落库串行化
	httpsCert *httpsCertHolder
	certState *certState
	certMu    sync.Mutex
}

func New(cfg Config, db *gorm.DB) *Server {
	return &Server{
		config:      cfg,
		db:          db,
		mgr:         newManager(),
		joinLimiter: newJoinRateLimiter(),
		httpsCert:   newHTTPSCertHolder(),
		certState:   newCertState(),
		startedAt:   time.Now(),
	}
}

// autoRegisterEnabled 读取运行时自动注册开关
func (s *Server) autoRegisterEnabled() bool {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return s.config.AutoRegister
}

// setAutoRegister 设置运行时自动注册开关（重启后恢复为 YAML 配置值）
func (s *Server) setAutoRegister(v bool) {
	s.cfgMu.Lock()
	s.config.AutoRegister = v
	s.cfgMu.Unlock()
}

// multitenantEnabled 读取多租户开关（只读，启动时由 YAML 决定）。
func (s *Server) multitenantEnabled() bool {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return s.config.MultitenantEnabled
}

// mutualAuthEnabled 读取双向认证开关
func (s *Server) mutualAuthEnabled() bool {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return s.config.MutualAuth
}

// ---------- 双向认证：设备公钥钉扎（方案 D） ----------

// errPubkeyConflict 同一 device_id 已钉扎了不同公钥（抢注/换钥，默认拒绝）
var errPubkeyConflict = errors.New("device_id already registered with different key")

// pinDevicePubkey 公钥钉扎：
//   - device_id 未注册 → INSERT（首次注册）
//   - 已注册且公钥相同 → 幂等，仅更新 last_seen_at
//   - 已注册但公钥不同 → 拒绝（errPubkeyConflict），公钥变更需运维审批
func (s *Server) pinDevicePubkey(deviceID, pubkeyPEM string) error {
	var rec models.DevicePubkey
	err := s.db.Where("device_id = ?", deviceID).First(&rec).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return s.db.Create(&models.DevicePubkey{
				DeviceID:  deviceID,
				PubkeyPEM: pubkeyPEM,
				Status:    1,
			}).Error
		}
		return err
	}
	if rec.PubkeyPEM != pubkeyPEM {
		return errPubkeyConflict
	}
	now := time.Now()
	return s.db.Model(&models.DevicePubkey{}).Where("device_id = ?", deviceID).
		Update("last_seen_at", &now).Error
}

// getPinnedPubKey 查公钥库取设备已钉扎的公钥（status=1 正常），用于 status/auth 验签。
func (s *Server) getPinnedPubKey(deviceID string) (*rsa.PublicKey, error) {
	var rec models.DevicePubkey
	if err := s.db.Where("device_id = ? AND status = 1", deviceID).First(&rec).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, fmt.Errorf("device pubkey not registered")
		}
		return nil, err
	}
	return ca.ParseDevicePubkey(rec.PubkeyPEM)
}

// SetRadiusController 注入 RADIUS 扩展运行时控制器（main.go 启动后调用，可为 nil）
func (s *Server) SetRadiusController(rc RadiusController) {
	s.cfgMu.Lock()
	s.radiusCtl = rc
	s.cfgMu.Unlock()
}

// radiusAdvertised join 填充每设备 RADIUS 参数所需的全局宣告配置快照
type radiusAdvertised struct {
	authEnabled bool
	acctEnabled bool
	server      string
	authPort    int
	acctPort    int
}

// currentRadiusAdvertised 加锁读取全局 RADIUS 宣告配置（运行时可被北向接口更新）
func (s *Server) currentRadiusAdvertised() radiusAdvertised {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return radiusAdvertised{
		authEnabled: s.config.RadiusAuthEnabled,
		acctEnabled: s.config.RadiusAcctEnabled,
		server:      s.config.RadiusAdvertisedServer,
		authPort:    s.config.RadiusAdvertisedAuthPort,
		acctPort:    s.config.RadiusAdvertisedAcctPort,
	}
}

func (s *Server) Start(ctx context.Context) error {
	s.mu.Lock()
	s.running = true
	s.mu.Unlock()

	// 0. 证书材料：数据库证书优先，缺失时回退配置文件/运行时自签。
	//    ca/server-auth 槽位校验失败 fail-closed；https 槽位失败回退文件/自签。
	caSvc := ca.Bootstrap()
	if err := s.initCertificates(); err != nil {
		logger.Errorf("[FRPC] certificate initialization failed: %v", err)
		return fmt.Errorf("certificate initialization: %w", err)
	}

	// 0.1 本地密码加密密钥对（ca 槽位）为必选项：
	//    join 新设备时加密生成默认密码、auth/凭证查询时解密比对，两种认证模式都依赖。
	//    缺失时 fail-closed，避免运行期请求路径上 ca.Get() 为 nil 触发空指针。
	if !caSvc.HasLocalCA() {
		logger.Errorf("[FRPC] CA service unavailable: ca/ca_key.pem and ca/ca_cert.pem not found " +
			"(required for device credential encryption; see ca/readme.txt)")
		return fmt.Errorf("CA service not initialized: ca/ca_key.pem and ca/ca_cert.pem are required")
	}

	// 0.5 双向认证（方案 D 公钥钉扎）：服务器证书链优先取数据库 server-auth 槽位，
	//     未配置时回退 server_cert_file/server_key_file（fail-closed）。
	if s.mutualAuthEnabled() {
		if !caSvc.HasServerAuth() {
			serverCert := strings.TrimSpace(s.config.ServerCertFile)
			serverKey := strings.TrimSpace(s.config.ServerKeyFile)
			if serverCert == "" || serverKey == "" {
				logger.Errorf("[FRPC] mutual_auth=true but server_cert_file/server_key_file not configured")
				return fmt.Errorf("mutual_auth: certificate paths not configured")
			}
			if err := ca.InitMutualAuth(serverCert, serverKey); err != nil {
				logger.Errorf("[FRPC] mutual auth CA init failed: %v", err)
				return fmt.Errorf("mutual auth init: %w", err)
			}
			// server-auth 由配置文件加载：补记来源（DB 无记录时）。
			if s.certState.source(certmgr.PurposeServerAuth) != "db" {
				s.certState.setSource(certmgr.PurposeServerAuth, "file")
			}
		}
		logger.Info("[FRPC] mutual auth enabled (pubkey pinning + server cert chain)")
	}

	// 0. 遥测告警引擎：播种内置规则 + 后台 worker（离线/颜色/通知重试）
	if s.config.AlertEnabled {
		if err := wifiagent.InitAlertEngine(s.db, wifiagent.AlertConfig{
			Enabled:  true,
			Webhooks: append([]string(nil), s.config.AlertWebhooks...),
			LLM:      s.config.AlertLLM,
		}); err != nil {
			logger.Errorf("[FRPC] wifiagent alert engine init failed: %v", err)
		}
		wifiagent.StartAlertWorker(ctx)
	}

	// 1. FRPS 认证服务器 (HTTP)
	authMux := http.NewServeMux()
	authMux.HandleFunc("/handler", s.eventHandler)
	authMux.HandleFunc("/clients", s.listClientsHandler)
	authMux.HandleFunc("/health", s.healthHandler)

	authPort := s.config.Port
	if authPort <= 0 {
		authPort = defaultAuthPort
	}
	authBind := strings.TrimSpace(s.config.AuthBind)
	if authBind == "" {
		authBind = defaultLocalBind
	}
	authWhitelist := effectiveWhitelist(s.config.AuthWhitelist)
	authAddr := net.JoinHostPort(authBind, strconv.Itoa(authPort))
	s.authServer = &http.Server{
		Addr:    authAddr,
		Handler: newIPACL(authWhitelist).middleware(authMux, "auth"),
	}
	logger.Infof("[FRPC] auth server starting on %s (HTTP, whitelist=%v)", authAddr, authWhitelist)

	go func() {
		if err := s.authServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Errorf("[FRPC] auth server error: %v", err)
		}
	}()

	// 2. 设备管理服务器 (HTTPS)
	if err := s.startDeviceServer(ctx); err != nil {
		logger.Errorf("[FRPC] device server start failed: %v", err)
	}

	// 3. 独立管理服务器 (HTTPS)
	if err := s.startManageServer(ctx); err != nil {
		logger.Errorf("[FRPC] manage server start failed: %v", err)
	}

	// 4. 设备历史指标：后台聚合（60s→300s→3600s）与过期清理
	s.startMetricsWorker(ctx)

	// 静态服务信息指标（恒为 1）
	s.cfgMu.RLock()
	ver := s.config.Version
	s.cfgMu.RUnlock()
	if ver == "" {
		ver = "dev"
	}
	metrics.Info.WithLabelValues(ver, s.startedAt.Format(time.RFC3339)).Set(1)

	// 等待 ctx 取消
	go func() {
		<-ctx.Done()
		s.Stop()
	}()

	return nil
}

func (s *Server) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.authServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		s.authServer.Shutdown(ctx)
		s.authServer = nil
	}

	s.stopDeviceServerLocked()
	s.stopManageServerLocked()

	if s.running {
		s.running = false
		logger.Info("[FRPC] servers stopped")
	}
}

func (s *Server) stopDeviceServerLocked() {
	if s.deviceCleanupStop != nil {
		close(s.deviceCleanupStop)
		s.deviceCleanupStop = nil
	}
	if s.deviceServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = s.deviceServer.Shutdown(ctx)
		s.deviceServer = nil
		logger.Info("[FRPC] device server stopped")
	}
}

func (s *Server) stopManageServerLocked() {
	if s.manageServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = s.manageServer.Shutdown(ctx)
		s.manageServer = nil
		logger.Info("[FRPC] manage server stopped")
	}
}

// ---------- DB 方法 ----------

// getSessionIDByUser 通过 device_id 查询设备的 session_id
func (s *Server) getSessionIDByUser(user string) (string, error) {
	if user == "" {
		return "", nil
	}
	var device models.Device
	err := s.db.Where("device_id = ? AND deleted_at IS NULL", user).First(&device).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return "", nil
		}
		return "", err
	}
	return device.SessionID, nil
}

// getDeviceCredentials 按 device_id 查询设备登录凭证
func (s *Server) getDeviceCredentials(deviceID string) (username, password string, found bool, err error) {
	var device models.Device
	err = s.db.Where("device_id = ? AND deleted_at IS NULL", deviceID).First(&device).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return "", "", false, nil
		}
		return "", "", false, err
	}
	return device.UserName, device.Password, true, nil
}

// getDeviceByDeviceID 按 device_id 查询设备
func (s *Server) getDeviceByDeviceID(deviceID string) (*models.Device, error) {
	var device models.Device
	err := s.db.Where("device_id = ? AND deleted_at IS NULL", deviceID).First(&device).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return &device, nil
}

// getDeviceByUMac 按 umac 查询设备（用于 join 时 umac 冲突后找到已存在记录）
func (s *Server) getDeviceByUMac(umac uint64) (*models.Device, error) {
	var device models.Device
	err := s.db.Where("umac = ? AND deleted_at IS NULL", umac).First(&device).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return &device, nil
}

// getDeviceBySessionID 按 session_id 精确查询设备（未删除）。
// 未找到返回 (nil, nil)；数据库错误返回 (nil, err)。
func (s *Server) getDeviceBySessionID(sessionID string) (*models.Device, error) {
	var device models.Device
	err := s.db.Where("session_id = ? AND deleted_at IS NULL", sessionID).First(&device).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return &device, nil
}

// genDeviceJoinPassword 生成设备默认登录凭证：
//   - user_name 固定为 "root"
//   - password 为 16 位随机字符串（大小写字母、数字、!@#）
//   - password 使用 CA 公钥加密后入库（RSA-OAEP-SHA256，Base64）
//
// 返回 user_name 与已加密的 password，错误时返回 err。
func genDeviceJoinPassword() (userName, encPassword string, err error) {
	const (
		pwdLen    = 16
		charset   = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#"
		charsetSz = 64 // 字符集含 62 个字母数字 + 3 个符号 = 64，正好 2^6
	)
	buf := make([]byte, pwdLen)
	for i := range buf {
		b, err := rand.Int(rand.Reader, big.NewInt(charsetSz))
		if err != nil {
			return "", "", err
		}
		buf[i] = charset[b.Int64()]
	}

	caService := ca.Get()
	if caService == nil {
		return "", "", errors.New("CA service not initialized")
	}
	enc, err := caService.Encrypt(buf)
	if err != nil {
		return "", "", fmt.Errorf("encrypt device password: %w", err)
	}
	return "root", enc, nil
}

// radSecretLen 每设备 RADIUS 共享密钥长度。
// 设备端 webauthd secret 接收缓冲 32 字节（含结尾 \0），安全上限 27 字符，取 24。
const radSecretLen = 24

// genRadiusSecret 生成每设备独立 RADIUS 共享密钥（仅大小写字母+数字，
// 避免符号在设备侧 shell/配置文件中引发转义问题）。
func genRadiusSecret() (string, error) {
	const charset = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	buf := make([]byte, radSecretLen)
	for i := range buf {
		b, err := rand.Int(rand.Reader, big.NewInt(int64(len(charset))))
		if err != nil {
			return "", err
		}
		buf[i] = charset[b.Int64()]
	}
	return string(buf), nil
}

func (s *Server) radiusEnabled() bool {
	ra := s.currentRadiusAdvertised()
	return ra.authEnabled || ra.acctEnabled
}

// buildRadiusJoinUpdates 按 join 时策略计算待写入的 RADIUS 列（仅含需更新项）。
//   - 地址/端口取全局宣告配置；nas_ip 同宣告服务器地址（ra.server，与下发给设备的
//     primary_auth_server 一致，代替 join HTTP 源 IP）；
//   - auth/acct secret 每设备各自独立随机生成，为空才生成（不覆盖已有值）；
//   - 地址/端口/nas_ip：全局宣告配置与库中当前值不一致时同步更新，
//     解决"配置变更后旧值滞留导致设备一直拿到过期地址"的问题；
//   - 半开时只处理已启用侧字段，另一侧留空，后续启用时下次 join 补齐。
//
// cur 为库中当前记录（新建设备传零值）；返回 map 同时适用于 struct 赋值与 Updates。
func (s *Server) buildRadiusJoinUpdates(cur *models.Device) (map[string]interface{}, error) {
	updates := map[string]interface{}{}
	ra := s.currentRadiusAdvertised()
	if !ra.authEnabled && !ra.acctEnabled {
		return updates, nil
	}

	// 宣告地址有效时才同步地址类字段，避免把空配置刷进库
	syncServer := ra.server != ""

	if ra.authEnabled {
		if syncServer && cur.RadAuthServer != ra.server {
			updates["rad_auth_server"] = ra.server
		}
		if ra.authPort > 0 && cur.RadAuthPort != ra.authPort {
			updates["rad_auth_port"] = ra.authPort
		}
		if cur.RadAuthSecret == "" {
			sec, err := genRadiusSecret()
			if err != nil {
				return nil, fmt.Errorf("gen rad auth secret: %w", err)
			}
			updates["rad_auth_secret"] = sec
		}
	}
	if ra.acctEnabled {
		if syncServer && cur.RadAcctServer != ra.server {
			updates["rad_acct_server"] = ra.server
		}
		if ra.acctPort > 0 && cur.RadAcctPort != ra.acctPort {
			updates["rad_acct_port"] = ra.acctPort
		}
		if cur.RadAcctSecret == "" {
			sec, err := genRadiusSecret()
			if err != nil {
				return nil, fmt.Errorf("gen rad acct secret: %w", err)
			}
			updates["rad_acct_secret"] = sec
		}
	}
	if syncServer && cur.RadNasIP != ra.server {
		updates["rad_nas_ip"] = ra.server
	}
	return updates, nil
}

// applyRadiusUpdatesToStruct 将 buildRadiusJoinUpdates 的结果写入设备 struct
// （用于新建设备 Create 前组装）。
func applyRadiusUpdatesToStruct(d *models.Device, u map[string]interface{}) {
	if v, ok := u["rad_auth_server"].(string); ok {
		d.RadAuthServer = v
	}
	if v, ok := u["rad_acct_server"].(string); ok {
		d.RadAcctServer = v
	}
	if v, ok := u["rad_nas_ip"].(string); ok {
		d.RadNasIP = v
	}
	if v, ok := u["rad_auth_secret"].(string); ok {
		d.RadAuthSecret = v
	}
	if v, ok := u["rad_acct_secret"].(string); ok {
		d.RadAcctSecret = v
	}
	if v, ok := u["rad_auth_port"].(int); ok {
		d.RadAuthPort = v
	}
	if v, ok := u["rad_acct_port"].(int); ok {
		d.RadAcctPort = v
	}
}

// upsertDeviceOnJoin 设备 join 时创建或更新设备记录
// （含每设备 RADIUS 对接参数的空值填充）。
func (s *Server) upsertDeviceOnJoin(req joinRequest, sessionID, clientIP string) error {
	deviceID := req.DeviceID
	if deviceID == "" {
		deviceID = req.MAC
	}
	umac := util.StrMac2Uint64(req.MAC)

	device, err := s.getDeviceByDeviceID(deviceID)
	if err != nil {
		return err
	}

	// 每设备 RADIUS 参数空值填充（新建设备 cur 为零值）
	radCur := device
	if radCur == nil {
		radCur = &models.Device{}
	}
	radUpdates, err := s.buildRadiusJoinUpdates(radCur)
	if err != nil {
		return err
	}

	now := time.Now()
	if device == nil {
		// 自动注册新设备：生成默认登录凭证（root + CA 公钥加密的随机密码）
		userName, encPassword, err := genDeviceJoinPassword()
		if err != nil {
			logger.Errorf("[FRPC JOIN] gen device credentials failed: device_id=%s err=%v", deviceID, err)
			return err
		}
		device = &models.Device{
			TenantOrgID:      "default",
			DeviceID:         deviceID,
			SessionID:        sessionID,
			LanIP:            req.IP,
			DeviceName:       req.Hostname,
			Model:            req.Model,
			Vendor:           "frpc",
			MACAddress:       req.MAC,
			UMac:             umac,
			PubKey:           req.PubKey,
			UserName:         userName,
			Password:         encPassword,
			Class:            2,
			Status:           "online",
			AssignmentStatus: "unassigned",
			LastHeartbeat:    &now,
			OnlineSince:      &now,
		}
		applyRadiusUpdatesToStruct(device, radUpdates)
		if err := s.db.Create(device).Error; err != nil {
			// 唯一冲突 → fallback 更新。
			// 注意：冲突可能来自 device_id 或 umac。典型场景是设备 device_id
			// 格式变化（如去掉 MAC 后缀）但 MAC/umac 不变，此时新 device_id
			// 查不到记录，但 Create 因 umac 唯一约束失败。需按 umac 找到已
			// 存在记录并更新其 device_id，否则 join 返回成功但 DB 无对应
			// device_id 记录，后续 AUTH 会查不到。
			if isDuplicateKeyError(err) {
				// 找到冲突的现有记录：优先按 device_id，其次按 umac
				var existing *models.Device
				if dev, e := s.getDeviceByDeviceID(deviceID); e == nil && dev != nil {
					existing = dev
				} else if umac != 0 {
					existing, _ = s.getDeviceByUMac(umac)
				}

				updates := map[string]interface{}{
					"device_id":      deviceID,
					"session_id":     sessionID,
					"status":         "online",
					"status_reason":  "",
					"last_heartbeat": now,
					"mac_address":    req.MAC,
					"online_since": gorm.Expr(
						"CASE WHEN online_since IS NULL OR status = 'offline' THEN ? ELSE online_since END", now),
				}
				if req.IP != "" {
					updates["lan_ip"] = req.IP
				}
				if req.Hostname != "" {
					updates["device_name"] = req.Hostname
				}
				if req.Model != "" {
					updates["model"] = req.Model
				}
				if req.PubKey != "" {
					updates["pub_key"] = req.PubKey
				}
				// RADIUS 参数空值填充（含首次生成每设备密钥）
				for k, v := range radUpdates {
					updates[k] = v
				}
				// 若现有记录无凭证，补齐（预注册场景）
				if existing == nil || existing.UserName == "" || existing.Password == "" {
					if userName, encPassword, ge := genDeviceJoinPassword(); ge == nil {
						updates["user_name"] = userName
						updates["password"] = encPassword
					} else {
						logger.Errorf("[FRPC JOIN] gen credentials on conflict failed: device_id=%s err=%v", deviceID, ge)
					}
				}
				// 优先按 device_id 更新（device_id 冲突场景）；
				// 若 0 行受影响，则按 umac 更新（umac 冲突场景）。
				res := s.db.Model(&models.Device{}).
					Where("device_id = ? AND deleted_at IS NULL", deviceID).
					Updates(updates)
				if res.Error != nil {
					return res.Error
				}
				if res.RowsAffected == 0 && umac != 0 {
					res = s.db.Model(&models.Device{}).
						Where("umac = ? AND deleted_at IS NULL", umac).
						Updates(updates)
					if res.Error != nil {
						return res.Error
					}
				}
				if res.RowsAffected > 0 {
					logger.Infof("[FRPC] join upsert on conflict: device_id=%s (rows=%d)", deviceID, res.RowsAffected)
				} else {
					logger.Warnf("[FRPC] join upsert on conflict affected 0 rows: device_id=%s umac=%d", deviceID, umac)
				}
				return nil
			}
			return err
		}
		logger.Infof("[FRPC] auto-registered new device: device_id=%s mac=%s", deviceID, req.MAC)
		return nil
	}

	// 更新已有设备
	updates := map[string]interface{}{
		"session_id":     sessionID,
		"status":         "online",
		"status_reason":  "",
		"last_heartbeat": now,
		"online_since": gorm.Expr(
			"CASE WHEN online_since IS NULL OR status = 'offline' THEN ? ELSE online_since END", now),
	}
	if req.Hostname != "" {
		updates["device_name"] = req.Hostname
	}
	if req.Model != "" {
		updates["model"] = req.Model
	}
	if req.PubKey != "" {
		updates["pub_key"] = req.PubKey
	}
	if req.MAC != "" {
		updates["mac_address"] = req.MAC
	}
	if req.IP != "" {
		updates["lan_ip"] = req.IP
	}
	if umac != 0 {
		updates["umac"] = umac
	}

	// RADIUS 参数空值填充（已有值含北向接口编辑值不被覆盖）
	for k, v := range radUpdates {
		updates[k] = v
	}

	// 预注册的设备可能没有凭证（username/password 为空），
	// 上线时补齐，否则后续 LuCI 登录认证失败。
	if device.UserName == "" || device.Password == "" {
		userName, encPassword, err := genDeviceJoinPassword()
		if err != nil {
			logger.Errorf("[FRPC JOIN] gen credentials on join failed: device_id=%s err=%v", deviceID, err)
		} else {
			updates["user_name"] = userName
			updates["password"] = encPassword
		}
	}

	return s.db.Model(&models.Device{}).
		Where("device_id = ? AND deleted_at IS NULL", deviceID).
		Updates(updates).Error
}

// markOfflineDevices 扫描 devices 表，将心跳超时的在线设备标记为离线。
// 超时阈值 = OfflineTimeoutVal() 秒。标记离线时同时清除 online_since，
// 并补一个 online=0 的历史指标点（沿用最后一次状态快照）。
func (s *Server) markOfflineDevices() {
	timeout := time.Duration(s.config.OfflineTimeoutVal()) * time.Second
	now := time.Now()
	threshold := now.Add(-timeout)

	// 先取出待离线设备快照（含上报 extension 所需字段），便于补记离线指标点与 stop 上报
	var stale []models.Device
	if err := s.db.
		Where("status = ? AND deleted_at IS NULL AND last_heartbeat < ?", "online", threshold).
		Find(&stale).Error; err != nil {
		logger.Errorf("[FRPC] markOfflineDevices query failed: %v", err)
		return
	}
	if len(stale) == 0 {
		return
	}

	result := s.db.Model(&models.Device{}).
		Where("status = ? AND deleted_at IS NULL AND last_heartbeat < ?", "online", threshold).
		Updates(map[string]interface{}{
			"status":       "offline",
			"online_since": nil,
		})
	if result.Error != nil {
		logger.Errorf("[FRPC] markOfflineDevices failed: %v", result.Error)
		return
	}
	if result.RowsAffected > 0 {
		logger.Infof("[FRPC] %d device(s) marked offline (heartbeat older than %ds)",
			result.RowsAffected, int(timeout.Seconds()))
	}
	for _, d := range stale {
		// 仅对确实已离线的设备补点（查询与更新之间可能已重新上报）
		var cnt int64
		s.db.Model(&models.Device{}).
			Where("device_id = ? AND status = ? AND deleted_at IS NULL", d.DeviceID, "offline").
			Count(&cnt)
		if cnt > 0 {
			s.recordOfflineMetric(d.DeviceID, d.AdditionalData)

			// 设备心跳超时 → 上报服务 stop（class=1 仅超时触发）
			if s.deviceReporter != nil {
				s.deviceReporter.EnqueueStop(&d, now)
			}
		}
	}
}

// forcedOfflineHold 是管理端强制离线（如固件升级）的保护窗口。窗口内设备仍可能
// 通过 FRPS Ping / 周期状态上报把状态翻回在线，这里统一抑制，等设备重启完成
// join 或窗口结束后再恢复正常判定。
const forcedOfflineHold = 5 * time.Minute

// inForcedOfflineHold 判断设备是否处于管理端强制离线的保护窗口内。
func (s *Server) inForcedOfflineHold(deviceID string) bool {
	var dev models.Device
	if err := s.db.Select("status,status_reason,updated_at").
		Where("device_id = ? AND deleted_at IS NULL", deviceID).
		First(&dev).Error; err != nil {
		return false
	}
	return dev.Status == "offline" && dev.StatusReason != "" &&
		time.Since(dev.UpdatedAt) < forcedOfflineHold
}

// updateDeviceHeartbeat 更新设备心跳（FRPS Ping 调用）
func (s *Server) updateDeviceHeartbeat(deviceID, sessionID string) error {
	if s.inForcedOfflineHold(deviceID) {
		return nil
	}
	now := time.Now()
	updates := map[string]interface{}{
		"status":         "online",
		"status_reason":  "",
		"last_heartbeat": now,
		// 仅当之前离线或 online_since 为空时重置，实现"重新计算在线时间"
		"online_since": gorm.Expr(
			"CASE WHEN online_since IS NULL OR status = 'offline' THEN ? ELSE online_since END", now),
	}
	if sessionID != "" {
		updates["session_id"] = sessionID
	}
	result := s.db.Model(&models.Device{}).
		Where("device_id = ? AND deleted_at IS NULL", deviceID).
		Updates(updates)
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected == 0 {
		logger.Warnf("[FRPC] updateDeviceHeartbeat affected 0 rows: device_id=%s", deviceID)
	}
	return nil
}

// updateDeviceExtIP 认证成功后更新设备 ext_ip_address
func (s *Server) updateDeviceExtIP(deviceID, extIP, sessionID string) error {
	if s.inForcedOfflineHold(deviceID) {
		return nil
	}
	now := time.Now()
	updates := map[string]interface{}{
		"ext_ip_address": extIP,
		"status":         "online",
		"status_reason":  "",
		"last_heartbeat": now,
		"online_since": gorm.Expr(
			"CASE WHEN online_since IS NULL OR status = 'offline' THEN ? ELSE online_since END", now),
	}
	if sessionID != "" {
		updates["session_id"] = sessionID
	}
	return s.db.Model(&models.Device{}).
		Where("device_id = ? AND deleted_at IS NULL", deviceID).
		Updates(updates).Error
}

// clearDeviceSessionID 清空设备在 devices 表中残留的失效会话 ID（内存会话已过期时调用）
func (s *Server) clearDeviceSessionID(deviceID string) {
	result := s.db.Model(&models.Device{}).
		Where("device_id = ? AND deleted_at IS NULL", deviceID).
		Update("session_id", "")
	if result.Error != nil {
		logger.Warnf("[FRPC AUTH] clear stale session_id failed: device_id=%s err=%v", deviceID, result.Error)
		return
	}
	logger.Infof("[FRPC AUTH] cleared stale session_id: device_id=%s", deviceID)
}

// updateDeviceStatus 设备状态上报后更新设备信息
func (s *Server) updateDeviceStatus(deviceID string, st statusRequest) error {
	if s.inForcedOfflineHold(deviceID) {
		return nil
	}
	now := time.Now()
	additional := map[string]interface{}{
		"source":       "frpc",
		"cpu_temp":     st.CPUTemp,
		"mem_total":    st.MemTotal,
		"mem_free":     st.MemFree,
		"disk_total":   st.DiskTotal,
		"disk_free":    st.DiskFree,
		"net_rx_bytes": st.NetRxBytes,
		"net_tx_bytes": st.NetTxBytes,
		"reported_at":  now.Format(time.RFC3339),
	}
	additionalJSON, _ := json.Marshal(additional)

	updates := map[string]interface{}{
		"status":         "online",
		"status_reason":  "",
		"last_heartbeat": now,
		"online_since": gorm.Expr(
			"CASE WHEN online_since IS NULL OR status = 'offline' THEN ? ELSE online_since END", now),
		"additional_data": additionalJSON,
	}
	if st.IP != "" {
		updates["lan_ip"] = st.IP
	}

	result := s.db.Model(&models.Device{}).
		Where("device_id = ? AND deleted_at IS NULL", deviceID).
		Updates(updates)
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected > 0 {
		// 历史指标采样点：失败仅告警，不影响设备状态上报
		s.recordDeviceMetric(deviceID, st, now)

		// 设备在线心跳 → 上报服务 update（按设备节流，失败不影响接入）
		if s.deviceReporter != nil {
			var dev models.Device
			if err := s.db.Where("device_id = ? AND deleted_at IS NULL", deviceID).First(&dev).Error; err != nil {
				logger.Warnf("查询设备失败（上报 update 跳过）device=%s: %v", deviceID, err)
			} else {
				s.deviceReporter.EnqueueUpdate(&dev, now)
			}
		}
	}
	return nil
}

func isDuplicateKeyError(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "23505") ||
		strings.Contains(s, "duplicate key value violates unique constraint") ||
		strings.Contains(s, "UNIQUE constraint failed")
}

// ---------- 响应工具 ----------

func (s *Server) writeDeviceResp(w http.ResponseWriter, code int, msg string, body interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(api.NewResponse(code, msg, body))
}

func (s *Server) writeAuthResp(w http.ResponseWriter, resp authResp) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

func generateAuthToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func maskToken(token string) string {
	if len(token) <= 8 {
		return "***"
	}
	return token[:8] + "***(" + strconv.Itoa(len(token)) + " chars)"
}

func maskKeyLog(s string) string {
	if s == "" {
		return "(empty)"
	}
	if idx := strings.Index(s, " "); idx > 0 {
		return s[:idx] + " ***(" + strconv.Itoa(len(s)) + " chars)"
	}
	return "***(" + strconv.Itoa(len(s)) + " chars)"
}

// listClientsHandler 返回在线客户端列表
func (s *Server) listClientsHandler(w http.ResponseWriter, r *http.Request) {
	result := "ok"
	defer func() {
		metrics.FrpsClientListRequestsTotal.WithLabelValues(result).Inc()
	}()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(s.mgr.ListClients()); err != nil {
		result = "error"
	}
}

// healthHandler FRPS 认证服务器健康检查
func (s *Server) healthHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"status":         "ok",
		"time":           time.Now().Format(time.RFC3339),
		"client_cnt":     s.mgr.ClientCount(),
		"online_devices": s.mgr.SessionCount(),
	})
}

// ---------- 来源 IP 白名单 ----------

// effectiveWhitelist 返回生效的白名单条目，未配置（或全为空串）时默认 127.0.0.1。
func effectiveWhitelist(entries []string) []string {
	for _, e := range entries {
		if strings.TrimSpace(e) != "" {
			return entries
		}
	}
	return []string{defaultLocalBind}
}

// ipACL 来源 IP 白名单，条目支持单个 IP 与 CIDR
// （如 127.0.0.1、192.168.1.0/24、::1/128）。
type ipACL struct {
	ips  []net.IP
	nets []*net.IPNet
}

func newIPACL(entries []string) *ipACL {
	acl := &ipACL{}
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if strings.Contains(e, "/") {
			_, ipNet, err := net.ParseCIDR(e)
			if err != nil {
				logger.Warnf("[FRPC] whitelist: invalid CIDR %q, skipped", e)
				continue
			}
			acl.nets = append(acl.nets, ipNet)
			continue
		}
		ip := net.ParseIP(e)
		if ip == nil {
			logger.Warnf("[FRPC] whitelist: invalid IP %q, skipped", e)
			continue
		}
		acl.ips = append(acl.ips, ip)
	}
	// 配置全部非法时回退默认值，避免误放开端口
	if len(acl.ips) == 0 && len(acl.nets) == 0 {
		logger.Warnf("[FRPC] whitelist: no valid entry, fallback to %s", defaultLocalBind)
		acl.ips = append(acl.ips, net.ParseIP(defaultLocalBind))
	}
	return acl
}

func (a *ipACL) allowed(ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, want := range a.ips {
		if want.Equal(ip) {
			return true
		}
	}
	for _, n := range a.nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// middleware 拒绝不在白名单内的来源地址，name 用于日志区分端口
func (a *ipACL) middleware(next http.Handler, name string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !a.allowed(remoteIP(r)) {
			logger.Warnf("[FRPC] %s access denied by whitelist: remote=%s method=%s path=%s",
				name, r.RemoteAddr, r.Method, r.URL.Path)
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// remoteIP 提取请求来源 IP（去除端口）
func remoteIP(r *http.Request) net.IP {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	return net.ParseIP(strings.TrimSpace(host))
}
