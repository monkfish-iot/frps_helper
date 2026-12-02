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

package config

import (
	"fmt"

	"github.com/spf13/viper"
)

type Config struct {
	Database    DatabaseConfig    `mapstructure:"database"`
	FRPC        FRPCConfig        `mapstructure:"frpc"`
	Radius      RadiusConfig      `mapstructure:"radius"`
	Log         LogConfig         `mapstructure:"log"`
	MultiTenant MultiTenantConfig `mapstructure:"multitenant"`
}

// MultiTenantConfig 多租户开关。默认关闭；关闭时 devices.tenant_org_id 恒为 "default"，
// 北向设备查询不过滤租户，行为与开源版单租户完全一致。
type MultiTenantConfig struct {
	Enabled bool `mapstructure:"enabled"`
}

// RadiusConfig RADIUS 扩展配置
type RadiusConfig struct {
	// 两个独立开关：认证服务、记账服务，默认均关闭
	AuthEnable bool `mapstructure:"auth_enable"`
	AcctEnable bool `mapstructure:"acct_enable"`

	AuthListenAddr      string `mapstructure:"auth_listen_addr"`
	AuthListenPort      int    `mapstructure:"auth_listen_port"`
	AcctListenAddr      string `mapstructure:"acct_listen_addr"`
	AcctListenPort      int    `mapstructure:"acct_listen_port"`
	AuthSecret          string `mapstructure:"auth_secret"`
	AcctSecret          string `mapstructure:"acct_secret"`
	AuthTimeout         int    `mapstructure:"auth_timeout"`
	AcctTimeout         int    `mapstructure:"acct_timeout"`
	AcctSessionTimeout  int    `mapstructure:"acct_session_timeout"`
	AcctCleanupInterval int    `mapstructure:"acct_cleanup_interval"`

	// 对设备宣告的 RADIUS 接入参数（join 时写入 devices 表并下发）。
	// 设备经公网/NAT 访问，对外地址端口可能与监听地址不同，故单独配置：
	// advertised_server 为空时回退 frpc.xfrpc_server_addr；
	// advertised_auth_port/acct_port 为 0 时分别回退 auth/acct_listen_port。
	AdvertisedServer   string `mapstructure:"advertised_server"`
	AdvertisedAuthPort int    `mapstructure:"advertised_auth_port"`
	AdvertisedAcctPort int    `mapstructure:"advertised_acct_port"`

	// 认证源：设备以 RADIUS 接入时（Access-Request），本机如何处理认证。
	//   - device（默认）：按 devices 表本地设备凭证（CA 解密比对），不转发；
	//   - local：按 local_users 表本地用户（独立于设备凭证，见需求 1-7），不转发；
	//   - radius：转发上游 RADIUS（upstream_* 参数）；
	//   - ldap：转发 LDAP/AD（ldap_* 参数）；
	//   - http：转发 HTTP(S) 认证源（http_* 参数）。
	// 记账请求：radius 模式转发上游（同时本地落库）；http 模式配置 acct_url 时异步转发；
	// ldap/local 仅本地落库。
	AuthSource string `mapstructure:"auth_source"`

	// 上游 RADIUS（auth_source=radius 时使用）：把 Access-Request 转发到上游并原样回传结果。
	// upstream_server 为上游地址（不含端口），端口默认 1812/1813。
	UpstreamServer   string `mapstructure:"upstream_server"`
	UpstreamAuthPort int    `mapstructure:"upstream_auth_port"`
	UpstreamAcctPort int    `mapstructure:"upstream_acct_port"`
	UpstreamSecret   string `mapstructure:"upstream_secret"`
	// 会话超时（acct_session_timeout 内无 Interim-Update）时是否向上游发送
	// Accounting Stop 报文；未配置时默认发送（true）。
	UpstreamStopOnTimeout *bool `mapstructure:"upstream_stop_on_timeout"`

	// LDAP/AD（auth_source=ldap 时使用）：标准 search-then-bind。
	// 先用 ldap_bind_dn/ldap_bind_password（服务账号）绑定并检索用户条目，
	// 再用用户 DN + 用户密码重新绑定完成认证。
	LDAPServer       string `mapstructure:"ldap_server"`
	LDAPPort         int    `mapstructure:"ldap_port"`    // 默认 389；ldap_use_tls 时通常 636
	LDAPBindDN       string `mapstructure:"ldap_bind_dn"` // 服务账号 DN（可留空=匿名检索）
	LDAPBindPassword string `mapstructure:"ldap_bind_password"`
	LDAPBaseDN       string `mapstructure:"ldap_base_dn"`     // 检索根，如 ou=users,dc=example,dc=com
	LDAPUserFilter   string `mapstructure:"ldap_user_filter"` // 默认 (uid=%s)，%s 替换为转义后的用户名
	LDAPTimeout      int    `mapstructure:"ldap_timeout"`     // 秒，默认 5
	LDAPUseTLS       bool   `mapstructure:"ldap_use_tls"`     // true=ldaps

	// HTTP(S) 认证源（auth_source=http 时使用），协议见 HTTP认证源服务器端开发手册.md。
	HTTPAuthURL      string `mapstructure:"http_auth_url"`
	HTTPAcctURL      string `mapstructure:"http_acct_url"`      // 留空=不转发记账
	HTTPPasswordType string `mapstructure:"http_password_type"` // plain | md5，默认 plain
	HTTPSharedSecret string `mapstructure:"http_shared_secret"` // 请求 sign 校验字密钥；留空=不带 sign
	HTTPTimeout      int    `mapstructure:"http_timeout"`       // 单请求超时（秒），默认 5
	HTTPTLSVerify    bool   `mapstructure:"http_tls_verify"`    // true=校验服务器证书

	// 转发时强制写入的 NAS-IP-Address（属性 4）。
	// 非空时：收到的认证/记账报文中已携带 NAS-IP-Address 则替换，未携带则追加。
	// 用于 NAT/代理场景下向上游宣告正确的 NAS 地址。
	NASIP string `mapstructure:"nas_ip"`
}

// EffectiveAuthSource 返回归一化后的认证源（未知值回退 device）。
// device 最贴近初始行为：设备发 RADIUS 过来默认按设备凭证校验。
func (c RadiusConfig) EffectiveAuthSource() string {
	switch c.AuthSource {
	case "local", "device", "radius", "ldap", "http":
		return c.AuthSource
	default:
		return "device"
	}
}

// UpstreamStopOnTimeoutVal 返回超时是否向上游发送 STOP，未配置时默认 true。
func (c RadiusConfig) UpstreamStopOnTimeoutVal() bool {
	if c.UpstreamStopOnTimeout == nil {
		return true
	}
	return *c.UpstreamStopOnTimeout
}

// AdvertisedServerVal 返回对设备宣告的 RADIUS 服务器地址，未配置时回退。
func (c RadiusConfig) AdvertisedServerVal(fallback string) string {
	if c.AdvertisedServer != "" {
		return c.AdvertisedServer
	}
	return fallback
}

// AdvertisedAuthPortVal 返回宣告认证端口，未配置时回退监听端口。
func (c RadiusConfig) AdvertisedAuthPortVal() int {
	if c.AdvertisedAuthPort > 0 {
		return c.AdvertisedAuthPort
	}
	return c.AuthListenPort
}

// AdvertisedAcctPortVal 返回宣告记账端口，未配置时回退监听端口。
func (c RadiusConfig) AdvertisedAcctPortVal() int {
	if c.AdvertisedAcctPort > 0 {
		return c.AdvertisedAcctPort
	}
	return c.AcctListenPort
}

type DatabaseConfig struct {
	Type         string `mapstructure:"type"`     // sqlite | postgres，默认 sqlite
	File         string `mapstructure:"file"`     // SQLite 文件路径
	Host         string `mapstructure:"host"`     // PostgreSQL 主机
	Port         int    `mapstructure:"port"`     // PostgreSQL 端口
	Username     string `mapstructure:"username"` // PostgreSQL 用户名
	Password     string `mapstructure:"password"` // PostgreSQL 密码
	Database     string `mapstructure:"database"` // PostgreSQL 数据库名
	SSLMode      string `mapstructure:"sslmode"`  // PostgreSQL SSL 模式
	MaxIdleConns int    `mapstructure:"max_idle_conns"`
	MaxOpenConns int    `mapstructure:"max_open_conns"`
}

type FRPCConfig struct {
	Enable          bool     `mapstructure:"enable"`           // 是否启用
	AutoRegister    bool     `mapstructure:"auto_register"`    // 是否允许设备首次 join 时自动注册
	Port            int      `mapstructure:"port"`             // FRPS 认证 HTTP 端口
	AuthBind        string   `mapstructure:"auth_bind"`        // 认证端口绑定地址，默认 127.0.0.1
	AuthWhitelist   []string `mapstructure:"auth_whitelist"`   // 认证端口访问白名单（IP/CIDR），默认 127.0.0.1
	FrpsAdmin       string   `mapstructure:"frps_admin"`       // FRPS 管理用户名
	FrpsPassword    string   `mapstructure:"frps_password"`    // FRPS 管理密码
	FrpsPort        int      `mapstructure:"frps_port"`        // FRPS 端口
	FrpsAdminAddr   string   `mapstructure:"frps_admin_addr"`  // FRPS dashboard 地址（默认 127.0.0.1:9800，用于状态接口聚合）
	DevicePort      int      `mapstructure:"device_port"`      // 设备管理 HTTPS 端口
	ManagePort      int      `mapstructure:"manage_port"`      // 独立管理 HTTPS 端口
	ManageBind      string   `mapstructure:"manage_bind"`      // 管理端口绑定地址，默认 127.0.0.1
	ManageWhitelist []string `mapstructure:"manage_whitelist"` // 管理端口访问白名单（IP/CIDR），默认 127.0.0.1
	CredentialQuery bool     `mapstructure:"credential_query"` // 是否开放北向明文凭证查询接口（默认 false=关闭）
	CredentialToken string   `mapstructure:"credential_token"` // 查询接口可选 Bearer 令牌，为空则不校验
	DeviceTLS       bool     `mapstructure:"device_tls"`       // 是否启用 HTTPS
	DeviceCertFile  string   `mapstructure:"device_cert_file"` // TLS 证书文件路径
	DeviceKeyFile   string   `mapstructure:"device_key_file"`  // TLS 私钥文件路径

	// 双向认证（方案 D 公钥钉扎）：join/status/auth 请求验签 + 响应签名
	MutualAuth       bool   `mapstructure:"mutual_auth"`        // 双向认证开关，false=保持现有流程
	MutualAuthWindow int    `mapstructure:"mutual_auth_window"` // 时间戳容差（秒），默认 300
	ServerCertFile   string `mapstructure:"server_cert_file"`   // 服务器证书链（叶子+工厂CA），join 响应下发给设备验证
	ServerKeyFile    string `mapstructure:"server_key_file"`    // 服务器私钥，签名 join/status/auth 响应
	XfrpcServerAddr  string `mapstructure:"xfrpc_server_addr"`  // 下发给设备的 xfrpc 服务端地址
	XfrpcServerPort  int    `mapstructure:"xfrpc_server_port"`  // 下发给设备的 xfrpc 服务端端口
	StatusInterval   int    `mapstructure:"status_interval"`    // 设备状态上报周期（秒）
	SessionTTL       int    `mapstructure:"session_ttl"`        // 会话超时（秒）
	OfflineTimeout   int    `mapstructure:"offline_timeout"`    // 心跳超时阈值（秒）：超过此时间未收到心跳则标记离线，默认取 session_ttl

	// 随 join/status 响应下发的时钟与时区信息（不参与双向认证签名原文）。
	// 设备据此校正本地时间、写 /etc/config/system 时区和启用/配置 NTP。
	TZIANA     string   `mapstructure:"tz_iana"`     // IANA 时区名，如 Asia/Shanghai
	TZPosix    string   `mapstructure:"tz_posix"`    // POSIX TZ 串，如 CST-8
	NTPServers []string `mapstructure:"ntp_servers"` // 下发给设备的 NTP 服务器列表

	// 遥测告警引擎（wifiagent）：阈值评估 + webhook 通知
	AlertEnabled  bool     `mapstructure:"alert_enabled"`  // 告警引擎开关，默认 true
	AlertWebhooks []string `mapstructure:"alert_webhooks"` // webhook 通知地址列表（可对接飞书/钉钉/企微等机器人）

	// LLM 告警分析（OpenAI 兼容接口）：黄色告警触发大模型根因/建议分析，结果落库供 UI 展示
	AlertLLM AlertLLMConfig `mapstructure:"alert_llm"`
}

// AlertLLMConfig 大模型告警分析配置（任何 OpenAI 兼容 /chat/completions 接口均可）。
type AlertLLMConfig struct {
	Enabled       bool    `mapstructure:"enabled"`        // 是否启用，默认 false（不配置则不调用）
	APIURL        string  `mapstructure:"api_url"`        // 完整接口地址，如 https://api.deepseek.com/v1/chat/completions
	APIKey        string  `mapstructure:"api_key"`        // API 密钥
	Model         string  `mapstructure:"model"`          // 模型名，如 deepseek-chat / qwen-plus
	TimeoutSec    int     `mapstructure:"timeout_sec"`    // 请求超时（秒），默认 30
	MaxTokens     int     `mapstructure:"max_tokens"`     // 回答 token 上限，默认 512
	Temperature   float64 `mapstructure:"temperature"`    // 采样温度，默认 0.2（运维分析求稳定）
	MaxDailyCalls int     `mapstructure:"max_daily_calls"` // 每日调用上限（成本控制），默认 100，0=不限
	Trigger       string  `mapstructure:"trigger"`        // 触发级别：warning（默认）/critical/all
	PromptExtra   string  `mapstructure:"prompt_extra"`   // 追加的运维背景知识（拼入 system prompt）
}

type LogConfig struct {
	Level      string `mapstructure:"level"`
	Output     string `mapstructure:"output"`
	FilePath   string `mapstructure:"file_path"`
	MaxSize    int    `mapstructure:"max_size"`
	MaxBackups int    `mapstructure:"max_backups"`
	MaxAge     int    `mapstructure:"max_age"`
}

var Cfg *Config

func LoadConfig(configPath string) (*Config, error) {
	viper.SetConfigFile(configPath)
	viper.SetConfigType("yaml")
	// 遥测告警引擎默认开启（webhook 未配置时仅站内告警中心）
	viper.SetDefault("frpc.alert_enabled", true)
	// LLM 告警分析默认参数（enabled 默认 false，需显式配置 api_url/model 才生效）
	viper.SetDefault("frpc.alert_llm.timeout_sec", 30)
	viper.SetDefault("frpc.alert_llm.max_tokens", 512)
	viper.SetDefault("frpc.alert_llm.temperature", 0.2)
	viper.SetDefault("frpc.alert_llm.max_daily_calls", 100)
	viper.SetDefault("frpc.alert_llm.trigger", "warning")

	if err := viper.ReadInConfig(); err != nil {
		return nil, fmt.Errorf("failed to read config file: %w", err)
	}

	var config Config
	if err := viper.Unmarshal(&config); err != nil {
		return nil, fmt.Errorf("failed to unmarshal config: %w", err)
	}

	Cfg = &config
	return &config, nil
}

func Get() *Config {
	return Cfg
}

// SetRadius 同步内存全局配置的 radius 段。
// radius 段的持久化已迁移到数据库 radius_configs 单行表（见 models.RadiusConfig），
// 不再写回 config.yaml；文件中的 radius 段仅作为首次启动种子与回退默认值。
func SetRadius(r RadiusConfig) {
	if Cfg != nil {
		Cfg.Radius = r
	}
}
