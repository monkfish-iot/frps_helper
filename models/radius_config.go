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

package models

import (
	"errors"
	"time"

	"gorm.io/gorm"

	"frps_helper/config"
)

// RadiusConfigRowID 全局 RADIUS 配置单行表主键（固定 1）。
const RadiusConfigRowID = 1

// RadiusConfig 全局 RADIUS 配置（单行表 radius_configs）。
//
// 配置分层：本表为覆盖层，config.yaml 的 radius 段为默认层。
// 首次启动表为空时把文件配置种子进本表；之后北向接口
// （GET/PUT /api/v1/config/radius）只读写本表，不再写回文件。
// 运维回退：删除该行并重启，即重新以文件默认值种子。
type RadiusConfig struct {
	ID uint `json:"id" gorm:"column:id;primaryKey"`

	// 两个独立开关：认证服务、记账服务
	AuthEnable bool `json:"auth_enable" gorm:"column:auth_enable;not null;default:false"`
	AcctEnable bool `json:"acct_enable" gorm:"column:acct_enable;not null;default:false"`

	AuthListenAddr string `json:"auth_listen_addr" gorm:"column:auth_listen_addr;size:64"`
	AuthListenPort int    `json:"auth_listen_port" gorm:"column:auth_listen_port"`
	AcctListenAddr string `json:"acct_listen_addr" gorm:"column:acct_listen_addr;size:64"`
	AcctListenPort int    `json:"acct_listen_port" gorm:"column:acct_listen_port"`
	AuthSecret     string `json:"auth_secret" gorm:"column:auth_secret;size:128"`
	AcctSecret     string `json:"acct_secret" gorm:"column:acct_secret;size:128"`

	AuthTimeout         int `json:"auth_timeout" gorm:"column:auth_timeout"`
	AcctTimeout         int `json:"acct_timeout" gorm:"column:acct_timeout"`
	AcctSessionTimeout  int `json:"acct_session_timeout" gorm:"column:acct_session_timeout"`
	AcctCleanupInterval int `json:"acct_cleanup_interval" gorm:"column:acct_cleanup_interval"`

	// 对设备宣告的 RADIUS 接入参数（join 时写入 devices 表并下发）
	AdvertisedServer   string `json:"advertised_server" gorm:"column:advertised_server;size:128"`
	AdvertisedAuthPort int    `json:"advertised_auth_port" gorm:"column:advertised_auth_port"`
	AdvertisedAcctPort int    `json:"advertised_acct_port" gorm:"column:advertised_acct_port"`

	// 认证源：local（本地设备凭证，默认）| radius | ldap | http
	AuthSource string `json:"auth_source" gorm:"column:auth_source;size:16"`

	// 上游 RADIUS 代理转发（auth_source=radius）
	UpstreamServer   string `json:"upstream_server" gorm:"column:upstream_server;size:128"`
	UpstreamAuthPort int    `json:"upstream_auth_port" gorm:"column:upstream_auth_port"`
	UpstreamAcctPort int    `json:"upstream_acct_port" gorm:"column:upstream_acct_port"`
	UpstreamSecret   string `json:"upstream_secret" gorm:"column:upstream_secret;size:128"`
	// 会话超时时是否向上游补发 Accounting Stop；nil=默认 true（与文件配置语义一致）
	UpstreamStopOnTimeout *bool `json:"upstream_stop_on_timeout" gorm:"column:upstream_stop_on_timeout"`

	// LDAP/AD（auth_source=ldap）
	LDAPServer       string `json:"ldap_server" gorm:"column:ldap_server;size:128"`
	LDAPPort         int    `json:"ldap_port" gorm:"column:ldap_port"`
	LDAPBindDN       string `json:"ldap_bind_dn" gorm:"column:ldap_bind_dn;size:255"`
	LDAPBindPassword string `json:"ldap_bind_password" gorm:"column:ldap_bind_password;size:255"`
	LDAPBaseDN       string `json:"ldap_base_dn" gorm:"column:ldap_base_dn;size:255"`
	LDAPUserFilter   string `json:"ldap_user_filter" gorm:"column:ldap_user_filter;size:255"`
	LDAPTimeout      int    `json:"ldap_timeout" gorm:"column:ldap_timeout"`
	LDAPUseTLS       bool   `json:"ldap_use_tls" gorm:"column:ldap_use_tls;not null;default:false"`

	// HTTP(S)（auth_source=http）
	HTTPAuthURL      string `json:"http_auth_url" gorm:"column:http_auth_url;size:512"`
	HTTPAcctURL      string `json:"http_acct_url" gorm:"column:http_acct_url;size:512"`
	HTTPPasswordType string `json:"http_password_type" gorm:"column:http_password_type;size:16"`
	HTTPSharedSecret string `json:"http_shared_secret" gorm:"column:http_shared_secret;size:128"`
	HTTPTimeout      int    `json:"http_timeout" gorm:"column:http_timeout"`
	HTTPTLSVerify    bool   `json:"http_tls_verify" gorm:"column:http_tls_verify;not null;default:false"`

	// 转发时强制写入的 NAS-IP-Address（属性 4）
	NASIP string `json:"nas_ip" gorm:"column:nas_ip;size:64"`

	CreatedAt time.Time `json:"created_at" gorm:"column:created_at;autoCreateTime"`
	UpdatedAt time.Time `json:"updated_at" gorm:"column:updated_at;autoUpdateTime"`
}

func (RadiusConfig) TableName() string { return "radius_configs" }

// RadiusConfigFromConfig 运行时配置结构转单行模型（主键固定）。
func RadiusConfigFromConfig(c config.RadiusConfig) *RadiusConfig {
	return &RadiusConfig{
		ID:                    RadiusConfigRowID,
		AuthEnable:            c.AuthEnable,
		AcctEnable:            c.AcctEnable,
		AuthListenAddr:        c.AuthListenAddr,
		AuthListenPort:        c.AuthListenPort,
		AcctListenAddr:        c.AcctListenAddr,
		AcctListenPort:        c.AcctListenPort,
		AuthSecret:            c.AuthSecret,
		AcctSecret:            c.AcctSecret,
		AuthTimeout:           c.AuthTimeout,
		AcctTimeout:           c.AcctTimeout,
		AcctSessionTimeout:    c.AcctSessionTimeout,
		AcctCleanupInterval:   c.AcctCleanupInterval,
		AdvertisedServer:      c.AdvertisedServer,
		AdvertisedAuthPort:    c.AdvertisedAuthPort,
		AdvertisedAcctPort:    c.AdvertisedAcctPort,
		AuthSource:            c.AuthSource,
		UpstreamServer:        c.UpstreamServer,
		UpstreamAuthPort:      c.UpstreamAuthPort,
		UpstreamAcctPort:      c.UpstreamAcctPort,
		UpstreamSecret:        c.UpstreamSecret,
		UpstreamStopOnTimeout: c.UpstreamStopOnTimeout,
		LDAPServer:            c.LDAPServer,
		LDAPPort:              c.LDAPPort,
		LDAPBindDN:            c.LDAPBindDN,
		LDAPBindPassword:      c.LDAPBindPassword,
		LDAPBaseDN:            c.LDAPBaseDN,
		LDAPUserFilter:        c.LDAPUserFilter,
		LDAPTimeout:           c.LDAPTimeout,
		LDAPUseTLS:            c.LDAPUseTLS,
		HTTPAuthURL:           c.HTTPAuthURL,
		HTTPAcctURL:           c.HTTPAcctURL,
		HTTPPasswordType:      c.HTTPPasswordType,
		HTTPSharedSecret:      c.HTTPSharedSecret,
		HTTPTimeout:           c.HTTPTimeout,
		HTTPTLSVerify:         c.HTTPTLSVerify,
		NASIP:                 c.NASIP,
	}
}

// ToConfig 单行模型转运行时配置结构。
func (m *RadiusConfig) ToConfig() config.RadiusConfig {
	return config.RadiusConfig{
		AuthEnable:            m.AuthEnable,
		AcctEnable:            m.AcctEnable,
		AuthListenAddr:        m.AuthListenAddr,
		AuthListenPort:        m.AuthListenPort,
		AcctListenAddr:        m.AcctListenAddr,
		AcctListenPort:        m.AcctListenPort,
		AuthSecret:            m.AuthSecret,
		AcctSecret:            m.AcctSecret,
		AuthTimeout:           m.AuthTimeout,
		AcctTimeout:           m.AcctTimeout,
		AcctSessionTimeout:    m.AcctSessionTimeout,
		AcctCleanupInterval:   m.AcctCleanupInterval,
		AdvertisedServer:      m.AdvertisedServer,
		AdvertisedAuthPort:    m.AdvertisedAuthPort,
		AdvertisedAcctPort:    m.AdvertisedAcctPort,
		AuthSource:            m.AuthSource,
		UpstreamServer:        m.UpstreamServer,
		UpstreamAuthPort:      m.UpstreamAuthPort,
		UpstreamAcctPort:      m.UpstreamAcctPort,
		UpstreamSecret:        m.UpstreamSecret,
		UpstreamStopOnTimeout: m.UpstreamStopOnTimeout,
		LDAPServer:            m.LDAPServer,
		LDAPPort:              m.LDAPPort,
		LDAPBindDN:            m.LDAPBindDN,
		LDAPBindPassword:      m.LDAPBindPassword,
		LDAPBaseDN:            m.LDAPBaseDN,
		LDAPUserFilter:        m.LDAPUserFilter,
		LDAPTimeout:           m.LDAPTimeout,
		LDAPUseTLS:            m.LDAPUseTLS,
		HTTPAuthURL:           m.HTTPAuthURL,
		HTTPAcctURL:           m.HTTPAcctURL,
		HTTPPasswordType:      m.HTTPPasswordType,
		HTTPSharedSecret:      m.HTTPSharedSecret,
		HTTPTimeout:           m.HTTPTimeout,
		HTTPTLSVerify:         m.HTTPTLSVerify,
		NASIP:                 m.NASIP,
	}
}

// LoadRadiusConfig 读取全局 RADIUS 配置行；不存在时返回 (nil, nil)。
func LoadRadiusConfig(db *gorm.DB) (*RadiusConfig, error) {
	var m RadiusConfig
	err := db.First(&m, RadiusConfigRowID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &m, nil
}

// SaveRadiusConfig 覆盖写全局 RADIUS 配置行（不存在则创建）。
// 显式全列更新：开关/端口/空串等零值也必须落库（不能用默认的非零值 Updates 语义）。
func SaveRadiusConfig(db *gorm.DB, c config.RadiusConfig) error {
	m := RadiusConfigFromConfig(c)
	var cnt int64
	if err := db.Model(&RadiusConfig{}).Where("id = ?", RadiusConfigRowID).Count(&cnt).Error; err != nil {
		return err
	}
	if cnt == 0 {
		return db.Create(m).Error
	}
	return db.Model(&RadiusConfig{}).Where("id = ?", RadiusConfigRowID).
		Select("*").Omit("id", "created_at").Updates(m).Error
}
