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
	"os"
	"strings"
	"time"

	"github.com/spf13/viper"
)

// ReporterConfig 设备在线上报的独立配置（configs/report.yaml）。
//
// 默认关闭：配置文件不存在或 enabled=false 时不产生任何出站请求。
// 支持独立部署启用，上游代码保持默认关闭。
type ReporterConfig struct {
	Enabled bool   `mapstructure:"enabled"`
	BaseURL string `mapstructure:"base_url"` // 上报服务地址，如 http://127.0.0.1:8081
	Token   string `mapstructure:"token"`    // 上报服务 Bearer token

	// ReportInterval 同一设备两次 update 的最小间隔（秒），默认 60。
	ReportInterval int `mapstructure:"report_interval"`
	// BatchIntervalMS 上报 worker 批量发送间隔（毫秒），默认 200。
	BatchIntervalMS int `mapstructure:"batch_interval_ms"`
	// MaxAttempts 单条事件最大重试次数，超过丢弃并告警，默认 50。
	MaxAttempts int `mapstructure:"max_attempts"`
	// TLSInsecure 远程自签证书时跳过校验。
	TLSInsecure bool `mapstructure:"tls_insecure"`
}

// LoadReporterConfig 读取独立配置文件；文件不存在返回 (nil, nil) 表示功能关闭。
func LoadReporterConfig(path string) (*ReporterConfig, error) {
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("stat report config %q: %w", path, err)
	}

	v := viper.New()
	v.SetConfigFile(path)
	v.SetConfigType("yaml")
	if err := v.ReadInConfig(); err != nil {
		return nil, fmt.Errorf("read report config %q: %w", path, err)
	}

	var c ReporterConfig
	if err := v.Unmarshal(&c); err != nil {
		return nil, fmt.Errorf("unmarshal report config %q: %w", path, err)
	}
	c.BaseURL = strings.TrimRight(strings.TrimSpace(c.BaseURL), "/")
	c.Token = strings.TrimSpace(c.Token)
	if c.ReportInterval <= 0 {
		c.ReportInterval = 60
	}
	if c.BatchIntervalMS <= 0 {
		c.BatchIntervalMS = 200
	}
	if c.MaxAttempts <= 0 {
		c.MaxAttempts = 50
	}
	return &c, nil
}

// ReportIntervalVal 返回节流间隔。
func (c ReporterConfig) ReportIntervalVal() time.Duration {
	return time.Duration(c.ReportInterval) * time.Second
}

// BatchIntervalVal 返回 worker 批量间隔。
func (c ReporterConfig) BatchIntervalVal() time.Duration {
	return time.Duration(c.BatchIntervalMS) * time.Millisecond
}
