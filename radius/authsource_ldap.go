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
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"layeh.com/radius"

	"frps_helper/pkg/logger"
)

// forwardLDAPAuth 将设备 RADIUS 认证转发到 LDAP/AD：标准 search-then-bind。
// 先用服务账号按 ldap_user_filter 检索用户条目，再用用户 DN + 用户密码重新绑定；
// 绑定成功=Access-Accept，用户不存在/密码错误/连接失败=Access-Reject。
func (rs *RadiusServer) forwardLDAPAuth(ctx context.Context, w radius.ResponseWriter,
	p *radius.Packet, userName, remoteAddr string) {

	c := rs.c()
	if userName == "" {
		logger.Warnf("[RADIUS AUTH] LDAP reject: empty username from %s", remoteAddr)
		w.Write(p.Response(radius.CodeAccessReject))
		return
	}
	if c.LDAPServer == "" || c.LDAPBaseDN == "" {
		logger.Warnf("[RADIUS AUTH] LDAP reject: ldap_server/ldap_base_dn not configured, user=%s", userName)
		w.Write(p.Response(radius.CodeAccessReject))
		return
	}

	password, has, _ := rs.resolveProxyPassword(p, c)
	if !has || len(password) == 0 {
		logger.Warnf("[RADIUS AUTH] LDAP reject: empty password user=%s", userName)
		w.Write(p.Response(radius.CodeAccessReject))
		return
	}

	if err := ldapAuthenticate(ctx, c, userName, string(password)); err != nil {
		logger.Warnf("[RADIUS AUTH] LDAP reject: user=%s err=%v", userName, err)
		w.Write(p.Response(radius.CodeAccessReject))
		return
	}

	logger.Infof("[RADIUS AUTH] accept (ldap): user=%s", userName)
	w.Write(p.Response(radius.CodeAccessAccept))
}

// ldapAuthenticate 执行 search-then-bind 认证。
func ldapAuthenticate(ctx context.Context, c *Config, username, password string) error {
	host := c.LDAPServer
	port := c.LDAPPort
	scheme := "ldap"
	opts := []ldap.DialOpt{
		ldap.DialWithDialer(&net.Dialer{Timeout: time.Duration(c.LDAPTimeout) * time.Second}),
	}
	if c.LDAPUseTLS {
		scheme = "ldaps"
		opts = append(opts, ldap.DialWithTLSConfig(&tls.Config{ServerName: host}))
	}
	url := fmt.Sprintf("%s://%s:%d", scheme, host, port)

	conn, err := ldap.DialURL(url, opts...)
	if err != nil {
		return fmt.Errorf("dial %s: %w", url, err)
	}
	defer conn.Close()
	conn.SetTimeout(time.Duration(c.LDAPTimeout) * time.Second)

	if err := ctx.Err(); err != nil {
		return err
	}

	// 服务账号绑定（未配置时匿名检索）
	if c.LDAPBindDN != "" {
		if err := conn.Bind(c.LDAPBindDN, c.LDAPBindPassword); err != nil {
			return fmt.Errorf("service bind: %w", err)
		}
	}

	filter := strings.ReplaceAll(c.LDAPUserFilter, "%s", ldap.EscapeFilter(username))
	res, err := conn.Search(ldap.NewSearchRequest(
		c.LDAPBaseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		filter, []string{"dn"}, nil,
	))
	if err != nil {
		return fmt.Errorf("search %q: %w", filter, err)
	}
	switch len(res.Entries) {
	case 0:
		return fmt.Errorf("user not found")
	case 1:
	default:
		return fmt.Errorf("ambiguous user (matched %d entries)", len(res.Entries))
	}

	if err := conn.Bind(res.Entries[0].DN, password); err != nil {
		return fmt.Errorf("user bind: %w", err)
	}
	return nil
}
