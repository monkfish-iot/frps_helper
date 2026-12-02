package radius

import (
	"context"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
	"layeh.com/radius"
	"layeh.com/radius/rfc2865"

	"frps_helper/config"
	"frps_helper/models"
	"frps_helper/pkg/ca"
	"frps_helper/pkg/logger"
)

// TestMain 初始化日志器与 CA 服务（best-effort），避免测试中 logger.Log / ca.Get 为 nil
func TestMain(m *testing.M) {
	logger.InitLogger(&logger.LogConfig{Level: "error", Output: "stdout"})
	// 尝试初始化 CA（用于设备级认证密码解密），缺失时仅记录警告，不阻断测试
	if err := ca.Init(""); err != nil {
		logger.Warnf("[CA] not available in test env: %v (device-level auth tests assert CA-missing path)", err)
	}
	os.Exit(m.Run())
}

// ===== Mock 实现 =====

// mockDeviceAuth 模拟设备凭证查询（实现 DeviceAuthenticator + DeviceSecretResolver）
type mockDeviceAuth struct {
	devices   map[string]*models.Device // key: user_name
	secrets   map[string][2]string      // key: device_id → {authSecret, acctSecret}
	secretErr error
}

func (m *mockDeviceAuth) GetDeviceByUserName(userName string) (*models.Device, bool, error) {
	d, ok := m.devices[userName]
	if !ok {
		return nil, false, nil
	}
	return d, true, nil
}

func (m *mockDeviceAuth) GetRadiusSecretsByDeviceID(deviceID string) (string, string, bool, error) {
	if m.secretErr != nil {
		return "", "", false, m.secretErr
	}
	s, ok := m.secrets[deviceID]
	if !ok {
		return "", "", false, nil
	}
	return s[0], s[1], true, nil
}

func (m *mockDeviceAuth) ListRadiusSecrets() ([]string, error) {
	if m.secretErr != nil {
		return nil, m.secretErr
	}
	out := make([]string, 0, 2*len(m.secrets))
	for _, s := range m.secrets {
		if s[0] != "" {
			out = append(out, s[0])
		}
		if s[1] != "" {
			out = append(out, s[1])
		}
	}
	return out, nil
}

// captureWriter 捕获响应 Code
type captureWriter struct {
	code radius.Code
}

func (w *captureWriter) Write(p *radius.Packet) error {
	w.code = p.Code
	return nil
}

// ===== 测试工具 =====

// newTestServer 构造仅启用认证的测试实例（认证监听随机端口），并注册 Stop 清理
func newTestServer(t *testing.T, auth DeviceAuthenticator, secrets DeviceSecretResolver) *RadiusServer {
	t.Helper()
	rs := New(config.RadiusConfig{AuthEnable: true})
	// 覆盖为 127.0.0.1 + 随机端口（0），避免测试间冲突
	c := *rs.c()
	c.AuthListenAddr = "127.0.0.1"
	c.AuthListenPort = 0
	rs.cfg.Store(&c)
	if auth != nil {
		rs.SetDeviceAuthenticator(auth)
	}
	if secrets != nil {
		rs.SetDeviceSecretResolver(secrets)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		_ = rs.Stop()
	})
	if err := rs.Start(ctx); err != nil {
		t.Fatalf("start radius server: %v", err)
	}
	return rs
}

func callAuth(rs *RadiusServer, p *radius.Packet) radius.Code {
	req := &radius.Request{
		Packet:     p,
		LocalAddr:  &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)},
		RemoteAddr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000},
	}
	w := &captureWriter{}
	rs.handleAuth(w, req)
	return w.code
}

func newAuthPacket(t *testing.T, userName, userPassword, secret string) *radius.Packet {
	t.Helper()
	p := radius.New(radius.CodeAccessRequest, []byte(secret))
	if err := rfc2865.UserName_SetString(p, userName); err != nil {
		t.Fatalf("set User-Name: %v", err)
	}
	if userPassword != "" {
		if err := rfc2865.UserPassword_SetString(p, userPassword); err != nil {
			t.Fatalf("set User-Password: %v", err)
		}
	}
	return p
}

// ===== 认证测试 =====

// CA 不可用或解密失败时设备级认证必须拒绝（不泄露未知状态）
func TestDeviceAuthCAMissing(t *testing.T) {
	dev := &models.Device{DeviceID: "dev-1", UserName: "u1", Password: "not-valid-ciphertext", Status: "online"}
	rs := newTestServer(t, &mockDeviceAuth{devices: map[string]*models.Device{"u1": dev}}, nil)

	code := callAuth(rs, newAuthPacket(t, "u1", "secret123", "test-secret"))
	if code != radius.CodeAccessReject {
		t.Fatalf("want AccessReject, got %s", code)
	}
}

// user_name 未命中设备必须拒绝
func TestAuthDeviceNotFound(t *testing.T) {
	rs := newTestServer(t, &mockDeviceAuth{devices: map[string]*models.Device{}}, nil)

	code := callAuth(rs, newAuthPacket(t, "ghost", "secret123", "test-secret"))
	if code != radius.CodeAccessReject {
		t.Fatalf("want AccessReject, got %s", code)
	}
}

// 空用户名或空密码必须拒绝
func TestAuthEmptyUserNameOrNoCredential(t *testing.T) {
	rs := newTestServer(t, &mockDeviceAuth{}, nil)

	if code := callAuth(rs, newAuthPacket(t, "", "pw", "test-secret")); code != radius.CodeAccessReject {
		t.Fatalf("empty username: want AccessReject, got %s", code)
	}
	if code := callAuth(rs, newAuthPacket(t, "u1", "", "test-secret")); code != radius.CodeAccessReject {
		t.Fatalf("empty password: want AccessReject, got %s", code)
	}
}

// 设备级认证接受路径（依赖测试环境 CA 可用：加密真实密码后应 Accept）
func TestAuthDeviceLevelAccept(t *testing.T) {
	if ca.Get() == nil {
		t.Skip("CA not available in test env")
	}
	enc, err := ca.Get().Encrypt([]byte("secret123"))
	if err != nil {
		t.Fatalf("ca encrypt: %v", err)
	}
	dev := &models.Device{DeviceID: "dev-1", UserName: "u1", Password: enc, Status: "online"}
	rs := newTestServer(t, &mockDeviceAuth{devices: map[string]*models.Device{"u1": dev}}, nil)

	code := callAuth(rs, newAuthPacket(t, "u1", "secret123", "test-secret"))
	if code != radius.CodeAccessAccept {
		t.Fatalf("want AccessAccept, got %s", code)
	}

	// 密码错误必须拒绝
	code = callAuth(rs, newAuthPacket(t, "u1", "wrong", "test-secret"))
	if code != radius.CodeAccessReject {
		t.Fatalf("wrong password: want AccessReject, got %s", code)
	}
}

// ===== 每设备密钥解析测试 =====

func TestResolveDeviceSecret(t *testing.T) {
	rs := newTestServer(t, nil, &mockDeviceAuth{
		secrets: map[string][2]string{"dev-1": {"auth-sec", "acct-sec"}},
	})

	if got := rs.resolveDeviceSecret(secretKindAuth)("dev-1"); got != "auth-sec" {
		t.Fatalf("auth secret: want auth-sec, got %q", got)
	}
	if got := rs.resolveDeviceSecret(secretKindAcct)("dev-1"); got != "acct-sec" {
		t.Fatalf("acct secret: want acct-sec, got %q", got)
	}
	// 未登记设备 → 空串（调用方回退全局密钥）
	if got := rs.resolveDeviceSecret(secretKindAuth)("dev-x"); got != "" {
		t.Fatalf("unknown device: want empty, got %q", got)
	}
}

// ===== 记账数据访问测试（真实 SQLite） =====

func newAcctDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{
		Logger: gormlogger.Default.LogMode(gormlogger.Silent),
	})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if err := db.AutoMigrate(&models.RadiusAcctSession{}, &models.RadiusAcctSessionHistory{}); err != nil {
		t.Fatalf("automigrate: %v", err)
	}
	return db
}

func mustStart(t *testing.T, repo AcctRepository, nas, sessionID string) {
	t.Helper()
	now := time.Now()
	created, err := repo.StartSession(&models.RadiusAcctSession{
		NasIdentifier:  nas,
		AcctSessionID:  sessionID,
		Username:       "u1",
		AcctStartTime:  now,
		AcctUpdateTime: now,
	})
	if err != nil || !created {
		t.Fatalf("start session: created=%v err=%v", created, err)
	}
}

// Start 幂等：同 (nas, session_id) 重复 Start 不覆盖不报错
func TestAcctStartAndDedup(t *testing.T) {
	db := newAcctDB(t)
	repo := NewAcctRepo(db)
	mustStart(t, repo, "dev-1", "s-1")

	now := time.Now()
	created, err := repo.StartSession(&models.RadiusAcctSession{
		ID:             "other-id",
		NasIdentifier:  "dev-1",
		AcctSessionID:  "s-1",
		Username:       "u1",
		AcctStartTime:  now,
		AcctUpdateTime: now,
	})
	if err != nil {
		t.Fatalf("dup start err: %v", err)
	}
	if created {
		t.Fatal("dup start should report created=false")
	}

	var cnt int64
	db.Model(&models.RadiusAcctSession{}).
		Where("nas_identifier = ? AND acct_session_id = ?", "dev-1", "s-1").Count(&cnt)
	if cnt != 1 {
		t.Fatalf("online rows: want 1, got %d", cnt)
	}
}

// Interim 更新累计值；未知会话返回 ErrSessionNotFound
func TestAcctInterimUpdates(t *testing.T) {
	db := newAcctDB(t)
	repo := NewAcctRepo(db)
	mustStart(t, repo, "dev-1", "s-1")

	if err := repo.ApplyInterim("dev-1", "s-1", 100, 200, 300, time.Now()); err != nil {
		t.Fatalf("interim err: %v", err)
	}
	var sess models.RadiusAcctSession
	if err := db.Where("nas_identifier = ? AND acct_session_id = ?", "dev-1", "s-1").
		First(&sess).Error; err != nil {
		t.Fatalf("query session: %v", err)
	}
	if sess.AcctSessionTime != 100 || sess.AcctInputOctets != 200 || sess.AcctOutputOctets != 300 {
		t.Fatalf("accumulators not updated: %+v", sess)
	}

	if err := repo.ApplyInterim("dev-1", "unknown", 1, 1, 1, time.Now()); err != ErrSessionNotFound {
		t.Fatalf("unknown session: want ErrSessionNotFound, got %v", err)
	}
}

// Stop 归档历史并删除在线行；重复 Stop 报 ErrSessionNotFound
func TestAcctStopArchives(t *testing.T) {
	db := newAcctDB(t)
	repo := NewAcctRepo(db)
	mustStart(t, repo, "dev-1", "s-1")

	stopAt := time.Now()
	if err := repo.StopSession("dev-1", "s-1", 500, 600, 700, stopAt, 1); err != nil {
		t.Fatalf("stop err: %v", err)
	}

	// 在线行已删除
	var cnt int64
	db.Model(&models.RadiusAcctSession{}).
		Where("nas_identifier = ? AND acct_session_id = ?", "dev-1", "s-1").Count(&cnt)
	if cnt != 0 {
		t.Fatalf("online rows after stop: want 0, got %d", cnt)
	}

	// 历史行已写入（累计值取 Stop 上报值）
	var hist models.RadiusAcctSessionHistory
	if err := db.Where("nas_identifier = ? AND acct_session_id = ?", "dev-1", "s-1").
		First(&hist).Error; err != nil {
		t.Fatalf("query history: %v", err)
	}
	if hist.AcctSessionTime != 500 || hist.AcctInputOctets != 600 || hist.AcctOutputOctets != 700 {
		t.Fatalf("history accumulators: %+v", hist)
	}
	if hist.AcctTerminateCause != 1 {
		t.Fatalf("terminate cause: want 1, got %d", hist.AcctTerminateCause)
	}

	// 重复 Stop → 未知会话
	if err := repo.StopSession("dev-1", "s-1", 1, 1, 1, stopAt, 1); err != ErrSessionNotFound {
		t.Fatalf("dup stop: want ErrSessionNotFound, got %v", err)
	}
}

// 未知会话 Stop 返回 ErrSessionNotFound（Start 丢失场景）
func TestAcctUnknownSession(t *testing.T) {
	repo := NewAcctRepo(newAcctDB(t))
	if err := repo.StopSession("dev-1", "ghost", 1, 1, 1, time.Now(), 1); err != ErrSessionNotFound {
		t.Fatalf("want ErrSessionNotFound, got %v", err)
	}
}

// 超时会话被扫描归档，terminate_cause 固定 999
func TestAcctTimeoutArchive(t *testing.T) {
	db := newAcctDB(t)
	repo := NewAcctRepo(db)

	stale := time.Now().Add(-2 * time.Hour)
	if _, err := repo.StartSession(&models.RadiusAcctSession{
		NasIdentifier:  "dev-1",
		AcctSessionID:  "s-stale",
		Username:       "u1",
		AcctStartTime:  stale,
		AcctUpdateTime: stale,
	}); err != nil {
		t.Fatalf("start stale: %v", err)
	}

	expired, err := repo.FindExpiredSessions(time.Now().Add(-1 * time.Hour))
	if err != nil {
		t.Fatalf("find expired: %v", err)
	}
	if len(expired) != 1 {
		t.Fatalf("expired count: want 1, got %d", len(expired))
	}
	if err := repo.ArchiveSession(&expired[0], time.Now()); err != nil {
		t.Fatalf("archive: %v", err)
	}

	var cnt int64
	db.Model(&models.RadiusAcctSession{}).Count(&cnt)
	if cnt != 0 {
		t.Fatalf("online rows after archive: want 0, got %d", cnt)
	}
	var hist models.RadiusAcctSessionHistory
	if err := db.Where("acct_session_id = ?", "s-stale").First(&hist).Error; err != nil {
		t.Fatalf("query history: %v", err)
	}
	if hist.AcctTerminateCause != 999 {
		t.Fatalf("archive cause: want 999, got %d", hist.AcctTerminateCause)
	}
}

// Gigawords 合成完整字节数（RFC 2869）
func TestGigawordsToBytes(t *testing.T) {
	if got := gigawordsToBytes(1, 0); got != 1 {
		t.Fatalf("octets only: want 1, got %d", got)
	}
	if got := gigawordsToBytes(1, 1); got != 1<<32+1 {
		t.Fatalf("1GiB+1: want %d, got %d", 1<<32+1, got)
	}
}

// 并发上限 + 下线最早会话：按中心在线表补记被踢事件（含 NASIP），策略非 1 时不记录
func TestConcurrencyKickLog(t *testing.T) {
	db := newAcctDB(t)
	if err := db.AutoMigrate(&models.LocalUserLoginLog{}); err != nil {
		t.Fatalf("migrate login log: %v", err)
	}
	acct := NewAcctRepo(db)
	base := time.Now().Add(-5 * time.Minute)
	for i, sid := range []string{"s-old", "s-new"} {
		if _, err := acct.StartSession(&models.RadiusAcctSession{
			NasIdentifier:   "dev-1",
			AcctSessionID:   sid,
			Username:        "u1",
			FramedIPAddress: "10.0.0." + string(rune('1'+i)),
			AcctStartTime:   base.Add(time.Duration(i) * time.Minute),
			AcctUpdateTime:  base,
		}); err != nil {
			t.Fatalf("start %s: %v", sid, err)
		}
	}

	rs := New(config.RadiusConfig{})
	rs.SetLocalUserRepo(NewLocalUserRepo(db))
	rs.SetAcctRepo(acct)

	// 在线 2、上限 2、策略 1 → 踢除最早的 1 个（s-old）
	rs.logConcurrencyKick("u1", 2, 1, "47.108.220.103", "dev-1")

	var logs []models.LocalUserLoginLog
	if err := db.Order("id ASC").Find(&logs).Error; err != nil {
		t.Fatalf("list logs: %v", err)
	}
	if len(logs) != 1 {
		t.Fatalf("log count: want 1, got %d", len(logs))
	}
	if !strings.Contains(logs[0].Msg, "force_offline_by_concurrency") ||
		!strings.Contains(logs[0].Msg, "s-old") {
		t.Fatalf("unexpected msg: %s", logs[0].Msg)
	}
	if logs[0].NASIP != "47.108.220.103" || logs[0].NASID != "dev-1" {
		t.Fatalf("nas fields: got ip=%s id=%s", logs[0].NASIP, logs[0].NASID)
	}

	// 策略 0（拒绝新登录）不记录踢人事件
	rs.logConcurrencyKick("u1", 2, 0, "", "dev-1")
	logs = nil
	db.Order("id ASC").Find(&logs)
	if len(logs) != 1 {
		t.Fatalf("policy=0 should not log, got %d", len(logs))
	}
}

// ===== 本地用户网络策略属性测试 =====

// parseMonkfishVSA 解出 Vendor-Specific(26) 内的 Monkfish 子属性（子类型 → 整数值）。
func parseMonkfishVSA(t *testing.T, p *radius.Packet) map[byte]uint32 {
	t.Helper()
	out := map[byte]uint32{}
	found := false
	for _, avp := range p.Attributes {
		if avp.Type != rfc2865.VendorSpecific_Type {
			continue
		}
		vid, val, err := radius.VendorSpecific(avp.Attribute)
		if err != nil {
			t.Fatalf("parse vendor specific: %v", err)
		}
		if vid != monkfishVendorID {
			continue
		}
		found = true
		for len(val) >= 2 {
			tlvLen := int(val[1])
			if tlvLen < 3 || tlvLen > len(val) {
				t.Fatalf("invalid TLV length %d (remaining %d)", tlvLen, len(val))
			}
			typ, sub, err := radius.TLV(val[:tlvLen])
			if err != nil {
				t.Fatalf("parse TLV: %v", err)
			}
			v, err := radius.Integer(sub)
			if err != nil {
				t.Fatalf("parse TLV integer: %v", err)
			}
			out[typ] = v
			val = val[tlvLen:]
		}
	}
	if !found {
		t.Fatal("want Vendor-Specific(26) for vendor 10086, got none")
	}
	return out
}

// 配置齐全时应下发 27 + 26(10086) 且子属性 10/11/30/31 值与换算口径一致
func TestLocalUserAccessAcceptAttributes(t *testing.T) {
	u := &models.LocalUser{
		DownRateMbps:         100,
		UpRateMbps:           20,
		DataQuotaMB:          4096, // 4 GiB = 2^32 bytes：低位为 0、高位为 1
		SessionTimeoutSec:    28800,
		IdleTimeoutSec:       0,
		MaxOnline:            2,
		OnlineConflictPolicy: 1,
	}
	p := radius.New(radius.CodeAccessAccept, []byte("test-secret"))
	applyLocalUserAttributes(p, u)

	if got := uint32(rfc2865.SessionTimeout_Get(p)); got != 28800 {
		t.Fatalf("Session-Timeout: want 28800, got %d", got)
	}
	if _, err := rfc2865.IdleTimeout_Lookup(p); err == nil {
		t.Fatal("Idle-Timeout should be absent when 0")
	}

	vsa := parseMonkfishVSA(t, p)
	if vsa[vsaInRate] != 12500000 { // 100 Mbps
		t.Fatalf("sub 10 In-Rate: want 12500000, got %d", vsa[vsaInRate])
	}
	if vsa[vsaOutRate] != 2500000 { // 20 Mbps
		t.Fatalf("sub 11 Out-Rate: want 2500000, got %d", vsa[vsaOutRate])
	}
	if vsa[vsaQuotaDataLow] != 0 { // 1 GB 低位为 0，仍必须下发
		t.Fatalf("sub 30 Quota-Data low: want 0, got %d", vsa[vsaQuotaDataLow])
	}
	if vsa[vsaQuotaDataHigh] != 1 {
		t.Fatalf("sub 31 Quota-Giga-Data high: want 1, got %d", vsa[vsaQuotaDataHigh])
	}
	if vsa[vsaMaxOnline] != 2 {
		t.Fatalf("sub 54 Max-Parallel: want 2, got %d", vsa[vsaMaxOnline])
	}
	if vsa[vsaParallelPolicy] != 1 {
		t.Fatalf("sub 55 Parallel-Policy: want 1, got %d", vsa[vsaParallelPolicy])
	}
}

// 只配置并发策略时也应下发 54/55，且不存在速率/配额属性
func TestLocalUserOnlinePolicyOnly(t *testing.T) {
	p := radius.New(radius.CodeAccessAccept, []byte("test-secret"))
	applyLocalUserAttributes(p, &models.LocalUser{
		MaxOnline:            1,
		OnlineConflictPolicy: 0,
	})

	vsa := parseMonkfishVSA(t, p)
	if vsa[vsaMaxOnline] != 1 {
		t.Fatalf("sub 54 Max-Parallel: want 1, got %d", vsa[vsaMaxOnline])
	}
	if _, ok := vsa[vsaParallelPolicy]; !ok {
		t.Fatal("sub 55 Parallel-Policy should be present when max_online > 0")
	}
	if _, ok := vsa[vsaInRate]; ok {
		t.Fatal("sub 10 should be absent when rate is 0")
	}
}

// max_online=0 时不限制并发，54/55 均不下发
func TestLocalUserOnlinePolicyDisabled(t *testing.T) {
	p := radius.New(radius.CodeAccessAccept, []byte("test-secret"))
	applyLocalUserAttributes(p, &models.LocalUser{
		MaxOnline:            0,
		OnlineConflictPolicy: 1,
	})

	for _, avp := range p.Attributes {
		if avp.Type == rfc2865.VendorSpecific_Type {
			t.Fatal("should not emit Vendor-Specific when max_online is 0")
		}
	}
}

// 全部为 0 时回包不得携带 26/27/28（与改造前行为一致）
func TestLocalUserZeroAttributes(t *testing.T) {
	p := radius.New(radius.CodeAccessAccept, []byte("test-secret"))
	applyLocalUserAttributes(p, &models.LocalUser{})

	for _, avp := range p.Attributes {
		switch avp.Type {
		case rfc2865.VendorSpecific_Type, rfc2865.SessionTimeout_Type, rfc2865.IdleTimeout_Type:
			t.Fatalf("unexpected attribute %d for zero policy user", avp.Type)
		}
	}
}

// 空闲超时仅在非 0 时下发
func TestLocalUserIdleTimeoutAttribute(t *testing.T) {
	p := radius.New(radius.CodeAccessAccept, []byte("test-secret"))
	applyLocalUserAttributes(p, &models.LocalUser{IdleTimeoutSec: 600})

	if got := uint32(rfc2865.IdleTimeout_Get(p)); got != 600 {
		t.Fatalf("Idle-Timeout: want 600, got %d", got)
	}
	// 仅有空闲超时，不应产生厂商属性
	for _, avp := range p.Attributes {
		if avp.Type == rfc2865.VendorSpecific_Type {
			t.Fatal("should not emit Vendor-Specific when only idle timeout set")
		}
	}
}

// Mbps × 125000 超过 uint32 时跳过该速率属性，避免静默溢出
func TestLocalUserRateOverflowGuard(t *testing.T) {
	p := radius.New(radius.CodeAccessAccept, []byte("test-secret"))
	applyLocalUserAttributes(p, &models.LocalUser{DownRateMbps: 40000, UpRateMbps: 10})

	vsa := parseMonkfishVSA(t, p)
	if _, ok := vsa[vsaInRate]; ok {
		t.Fatalf("overflowing down rate should be skipped, got %d", vsa[vsaInRate])
	}
	if vsa[vsaOutRate] != 1250000 {
		t.Fatalf("sub 11 Out-Rate: want 1250000, got %d", vsa[vsaOutRate])
	}
}
