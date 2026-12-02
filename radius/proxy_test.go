package radius

import (
	"crypto/hmac"
	"crypto/md5"
	"testing"

	"layeh.com/radius"
	"layeh.com/radius/rfc2865"
	"layeh.com/radius/rfc2866"
	"layeh.com/radius/rfc2869"
)

const (
	testUpstreamSecret = "upstream-secret"
	testPassword       = "111"
)

// buildInbound 构造一个按 secret 加密 User-Password 的 Access-Request 并编码。
func buildInbound(t *testing.T, secret string) []byte {
	t.Helper()
	p := radius.New(radius.CodeAccessRequest, []byte(secret))
	p.Identifier = 7
	if err := rfc2865.UserName_AddString(p, "111"); err != nil {
		t.Fatal(err)
	}
	if err := rfc2865.UserPassword_AddString(p, testPassword); err != nil {
		t.Fatal(err)
	}
	wire, err := p.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

// forwardAndDecrypt 按代理逻辑转发到上游，并以上游密钥解密 User-Password。
func forwardAndDecrypt(t *testing.T, rs *RadiusServer, p *radius.Packet, c *Config) string {
	t.Helper()
	pw, has, _ := rs.resolveProxyPassword(p, c)
	req, err := buildUpstreamRequest(radius.CodeAccessRequest, p, c.UpstreamSecret, pw, has, c.NASIP)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := req.Encode()
	if err != nil {
		t.Fatal(err)
	}
	up, err := radius.Parse(wire, []byte(c.UpstreamSecret))
	if err != nil {
		t.Fatal(err)
	}
	return rfc2865.UserPassword_GetString(up)
}

// TestProxyAuthPasswordRoundTrip 入站密钥正确时，转发后上游应能解出原始密码。
func TestProxyAuthPasswordRoundTrip(t *testing.T) {
	rs := &RadiusServer{}
	p, err := radius.Parse(buildInbound(t, "local-secret"), []byte("local-secret"))
	if err != nil {
		t.Fatal(err)
	}
	c := &Config{AuthSecret: "global-secret", UpstreamSecret: testUpstreamSecret}

	pw, has, src := rs.resolveProxyPassword(p, c)
	if !has || string(pw) != testPassword || src != "inbound" {
		t.Fatalf("resolve = (%q, %v, %q), want (%q, true, inbound)", pw, has, src, testPassword)
	}
	if got := forwardAndDecrypt(t, rs, p, c); got != testPassword {
		t.Fatalf("upstream decrypted %q, want %q", got, testPassword)
	}
}

// TestProxyAuthPasswordSecretMismatchFallback NAS 实际使用上游共享密钥、
// 本机解析密钥不一致时，应回退到上游密钥解密，而不是把乱码密码转发给上游。
func TestProxyAuthPasswordSecretMismatchFallback(t *testing.T) {
	rs := &RadiusServer{}
	p, err := radius.Parse(buildInbound(t, testUpstreamSecret), []byte("wrong-local-secret"))
	if err != nil {
		t.Fatal(err)
	}
	c := &Config{AuthSecret: "global-secret", UpstreamSecret: testUpstreamSecret}

	pw, has, src := rs.resolveProxyPassword(p, c)
	if !has || string(pw) != testPassword || src != "upstream" {
		t.Fatalf("resolve = (%q, %v, %q), want (%q, true, upstream)", pw, has, src, testPassword)
	}
	if got := forwardAndDecrypt(t, rs, p, c); got != testPassword {
		t.Fatalf("upstream decrypted %q, want %q", got, testPassword)
	}
}

// TestDetectRequestSecretForAccessRequest 复现线上故障：NAS 未携带 NAS-Identifier，
// 本机只能回退全局密钥（与 NAS 不一致）。此时必须识别出 NAS 实际使用的设备密钥，
// 并用它给响应签名，否则客户端会以 authenticator mismatch 丢弃 Access-Accept。
func TestDetectRequestSecretForAccessRequest(t *testing.T) {
	rs := &RadiusServer{secretResolver: &mockDeviceAuth{
		secrets: map[string][2]string{"dev-1": {"device-secret", "device-acct-secret"}},
	}}
	c := &Config{AuthSecret: "global-secret", UpstreamSecret: testUpstreamSecret}
	srv := &udpRadiusServer{name: "AUTH", candidates: func() []passwordCandidate {
		return rs.secretCandidates(c)
	}}

	raw := buildInbound(t, "device-secret")
	prelim, err := radius.Parse(raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if verifyRequestSecret(prelim, raw, "global-secret") {
		t.Fatal("global secret must not verify a request encrypted with device secret")
	}
	if !verifyRequestSecret(prelim, raw, "device-secret") {
		t.Fatal("device secret should verify the request")
	}

	adopted, source, ok := srv.detectRequestSecret(prelim, raw, "global-secret")
	if !ok || adopted != "device-secret" || source != "device" {
		t.Fatalf("detect = (%q, %q, %v), want (device-secret, device, true)", adopted, source, ok)
	}

	// 以识别出的密钥解析并签名响应，NAS 用同一密钥应能验签通过
	req, err := radius.Parse(raw, []byte(adopted))
	if err != nil {
		t.Fatal(err)
	}
	wire, err := req.Response(radius.CodeAccessAccept).Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !radius.IsAuthenticResponse(wire, raw, []byte("device-secret")) {
		t.Fatal("response authenticator must validate with the NAS secret")
	}
}

// TestDetectRequestSecretForAccounting 记账报文自带 MD5 Request Authenticator，
// 回退密钥验签失败时应识别出设备记账密钥，避免记账包被直接丢弃。
func TestDetectRequestSecretForAccounting(t *testing.T) {
	rs := &RadiusServer{secretResolver: &mockDeviceAuth{
		secrets: map[string][2]string{"dev-1": {"device-secret", "device-acct-secret"}},
	}}
	c := &Config{AuthSecret: "global-secret", AcctSecret: "global-acct", UpstreamSecret: testUpstreamSecret}
	srv := &udpRadiusServer{name: "ACCT", candidates: func() []passwordCandidate {
		return rs.secretCandidates(c)
	}}

	p := radius.New(radius.CodeAccountingRequest, []byte("device-acct-secret"))
	p.Identifier = 9
	if err := rfc2866.AcctStatusType_Add(p, rfc2866.AcctStatusType_Value_Start); err != nil {
		t.Fatal(err)
	}
	if err := rfc2866.AcctSessionID_AddString(p, "sess-1"); err != nil {
		t.Fatal(err)
	}
	raw, err := p.Encode()
	if err != nil {
		t.Fatal(err)
	}
	prelim, err := radius.Parse(raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if verifyRequestSecret(prelim, raw, "global-acct") {
		t.Fatal("global acct secret must not verify a request signed with device acct secret")
	}

	adopted, source, ok := srv.detectRequestSecret(prelim, raw, "global-acct")
	if !ok || adopted != "device-acct-secret" || source != "device" {
		t.Fatalf("detect = (%q, %q, %v), want (device-acct-secret, device, true)", adopted, source, ok)
	}

	req, err := radius.Parse(raw, []byte(adopted))
	if err != nil {
		t.Fatal(err)
	}
	wire, err := req.Response(radius.CodeAccountingResponse).Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !radius.IsAuthenticResponse(wire, raw, []byte("device-acct-secret")) {
		t.Fatal("accounting response authenticator must validate with the NAS secret")
	}
}

// TestProxyAuthPasswordDeviceSecretFallback NAS 未携带 NAS-Identifier 时，
// 入站解析回退到全局密钥，但 NAS 实际使用设备密钥；应逐个尝试设备密钥兜底解密。
func TestProxyAuthPasswordDeviceSecretFallback(t *testing.T) {
	rs := &RadiusServer{secretResolver: &mockDeviceAuth{
		secrets: map[string][2]string{"dev-1": {"device-secret", ""}},
	}}
	// 报文用设备密钥加密，但解析时只能取到全局密钥（模拟无 NAS-Identifier）
	p, err := radius.Parse(buildInbound(t, "device-secret"), []byte("global-secret"))
	if err != nil {
		t.Fatal(err)
	}
	c := &Config{AuthSecret: "global-secret", UpstreamSecret: testUpstreamSecret}

	pw, has, src := rs.resolveProxyPassword(p, c)
	if !has || string(pw) != testPassword || src != "device" {
		t.Fatalf("resolve = (%q, %v, %q), want (%q, true, device)", pw, has, src, testPassword)
	}
	if got := forwardAndDecrypt(t, rs, p, c); got != testPassword {
		t.Fatalf("upstream decrypted %q, want %q", got, testPassword)
	}
}

// checkMessageAuthenticator 按 RFC 2869 §5.14 独立校验 wire 中的
// Message-Authenticator：头里换成 authenticator、MA 值置 0，整体做 HMAC-MD5。
func checkMessageAuthenticator(t *testing.T, wire, secret, authenticator []byte) bool {
	t.Helper()
	b := append([]byte(nil), wire...)
	copy(b[4:20], authenticator)
	for i := 20; i+2 <= len(b); {
		l := int(b[i+1])
		if l < 2 || i+l > len(b) {
			return false
		}
		if radius.Type(b[i]) == rfc2869.MessageAuthenticator_Type {
			if l != 18 {
				t.Fatalf("message-authenticator length = %d, want 18", l)
			}
			want := append([]byte(nil), b[i+2:i+18]...)
			for j := i + 2; j < i+18; j++ {
				b[j] = 0
			}
			h := hmac.New(md5.New, secret)
			h.Write(b)
			return hmac.Equal(want, h.Sum(nil))
		}
		i += l
	}
	return false
}

// TestProxyAuthMessageAuthenticatorResigned NAS 请求带 Message-Authenticator 时，
// 转发到上游前必须按上游密钥重算（丢弃会让上游验签失败/拒绝解密 User-Password）。
func TestProxyAuthMessageAuthenticatorResigned(t *testing.T) {
	rs := &RadiusServer{}
	in := radius.New(radius.CodeAccessRequest, []byte("local-secret"))
	in.Identifier = 11
	if err := rfc2865.UserName_AddString(in, "111"); err != nil {
		t.Fatal(err)
	}
	if err := rfc2865.UserPassword_AddString(in, testPassword); err != nil {
		t.Fatal(err)
	}
	// 入站报文自带 MA（内容任意，proxying 只看是否存在）
	if err := rfc2869.MessageAuthenticator_Add(in, make([]byte, 16)); err != nil {
		t.Fatal(err)
	}
	raw, err := in.Encode()
	if err != nil {
		t.Fatal(err)
	}
	p, err := radius.Parse(raw, []byte("local-secret"))
	if err != nil {
		t.Fatal(err)
	}
	c := &Config{AuthSecret: "local-secret", UpstreamSecret: testUpstreamSecret}

	pw, has, _ := rs.resolveProxyPassword(p, c)
	req, err := buildUpstreamRequest(radius.CodeAccessRequest, p, c.UpstreamSecret, pw, has, c.NASIP)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := req.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !checkMessageAuthenticator(t, wire, []byte(c.UpstreamSecret), wire[4:20]) {
		t.Fatal("forwarded request message-authenticator must validate with the upstream secret")
	}
	up, err := radius.Parse(wire, []byte(c.UpstreamSecret))
	if err != nil {
		t.Fatal(err)
	}
	if got := rfc2865.UserPassword_GetString(up); got != testPassword {
		t.Fatalf("upstream decrypted %q, want %q", got, testPassword)
	}
}

// TestProxyAccountingDropsUserPassword 记账报文的 Request Authenticator 由
// "零头 + 全部属性 + 密钥" 的 MD5 生成，无法在加密 User-Password 时得知最终值，
// 转发会写出一份上游只能解出乱码的密码；应直接不转发该属性。
func TestProxyAccountingDropsUserPassword(t *testing.T) {
	p := radius.New(radius.CodeAccountingRequest, []byte("local-secret"))
	p.Identifier = 12
	if err := rfc2866.AcctStatusType_Add(p, rfc2866.AcctStatusType_Value_Start); err != nil {
		t.Fatal(err)
	}
	if err := rfc2866.AcctSessionID_AddString(p, "sess-1"); err != nil {
		t.Fatal(err)
	}
	if err := rfc2865.UserPassword_AddString(p, testPassword); err != nil {
		t.Fatal(err)
	}
	if err := rfc2869.MessageAuthenticator_Add(p, make([]byte, 16)); err != nil {
		t.Fatal(err)
	}
	raw, err := p.Encode()
	if err != nil {
		t.Fatal(err)
	}
	in, err := radius.Parse(raw, []byte("local-secret"))
	if err != nil {
		t.Fatal(err)
	}

	pw, has, _ := (&RadiusServer{}).resolveProxyPassword(in, &Config{})
	req, err := buildUpstreamRequest(radius.CodeAccountingRequest, in, testUpstreamSecret, pw, has, "")
	if err != nil {
		t.Fatal(err)
	}
	wire, err := req.Encode()
	if err != nil {
		t.Fatal(err)
	}
	up, err := radius.Parse(wire, []byte(testUpstreamSecret))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := up.Lookup(rfc2865.UserPassword_Type); ok {
		t.Fatal("accounting request forwarded to upstream must not carry user-password")
	}
	if !radius.IsAuthenticRequest(wire, []byte(testUpstreamSecret)) {
		t.Fatal("accounting request authenticator must validate with the upstream secret")
	}
	if !checkMessageAuthenticator(t, wire, []byte(testUpstreamSecret), make([]byte, 16)) {
		t.Fatal("accounting message-authenticator must validate with a zero authenticator field")
	}
}

// TestProxyReplyMessageAuthenticator NAS 请求带 MA 时，回包也必须带按本机密钥
// 计算的有效 MA（BlastRADIUS 加固的 NAS 会丢弃没有 MA 的响应）。
func TestProxyReplyMessageAuthenticator(t *testing.T) {
	in := radius.New(radius.CodeAccessRequest, []byte("local-secret"))
	in.Identifier = 13
	if err := rfc2865.UserName_AddString(in, "111"); err != nil {
		t.Fatal(err)
	}
	if err := rfc2869.MessageAuthenticator_Add(in, make([]byte, 16)); err != nil {
		t.Fatal(err)
	}
	raw, err := in.Encode()
	if err != nil {
		t.Fatal(err)
	}
	p, err := radius.Parse(raw, []byte("local-secret"))
	if err != nil {
		t.Fatal(err)
	}

	reply := p.Response(radius.CodeAccessAccept)
	upResp := p.Response(radius.CodeAccessAccept) // 模拟上游响应（此处不含其它属性）
	upstreamHasMA := copyReplyAttributes(reply, upResp)
	if err := signReply(reply, p, upstreamHasMA); err != nil {
		t.Fatal(err)
	}
	wire, err := reply.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !radius.IsAuthenticResponse(wire, raw, []byte("local-secret")) {
		t.Fatal("response authenticator must validate with the local secret")
	}
	if !checkMessageAuthenticator(t, wire, []byte("local-secret"), p.Authenticator[:]) {
		t.Fatal("reply message-authenticator must validate with the local secret")
	}
}
