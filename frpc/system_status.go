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
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strings"
	"time"

	"frps_helper/internal/metrics"
	"frps_helper/models"
	"frps_helper/pkg/logger"
)

// defaultFrpsAdminAddr FRPS dashboard 默认地址（frps.toml [webServer] 默认 127.0.0.1:9800）。
const defaultFrpsAdminAddr = "127.0.0.1:9800"

// frpsProbeTimeout 聚合 FRPS dashboard 信息的单次请求超时。
const frpsProbeTimeout = 3 * time.Second

// serviceStatusService 是进程自身运行信息。
type serviceStatusService struct {
	Name             string    `json:"name"`
	Version          string    `json:"version"`
	StartedAt        time.Time `json:"started_at"`
	UptimeSeconds    int64     `json:"uptime_seconds"`
	Goroutines       int       `json:"goroutines"`
	MemoryAllocBytes uint64    `json:"memory_alloc_bytes"`
	MemorySysBytes   uint64    `json:"memory_sys_bytes"`
}

// serviceStatusRuntime 是 frps_helper 业务运行时汇总。
type serviceStatusRuntime struct {
	OnlineDevices int                    `json:"online_devices"`
	ClientCount   int                    `json:"client_cnt"`
	Database      map[string]interface{} `json:"database"`
	Radius        map[string]interface{} `json:"radius,omitempty"`
	AuthPort      int                    `json:"auth_port"`
	DevicePort    int                    `json:"device_port"`
	ManagePort    int                    `json:"manage_port"`
}

// frpsSummary 是 FRPS dashboard 聚合结果；不可达时 Reachable=false 并带 Error。
type frpsSummary struct {
	Reachable       bool   `json:"reachable"`
	Error           string `json:"error,omitempty"`
	Version         string `json:"version,omitempty"`
	BindPort        int    `json:"bind_port"`
	ClientCounts    int    `json:"client_counts"`
	OnlineClients   int    `json:"online_clients"`
	CurConns        int    `json:"cur_conns"`
	TotalTrafficIn  int64  `json:"total_traffic_in"`
	TotalTrafficOut int64  `json:"total_traffic_out"`
}

// handleSystemStatus 返回服务自身运行信息、业务汇总与 FRPS dashboard 概况，
// 供 MonkFish-UI 概况页展示各服务运行状态。
func (s *Server) handleSystemStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.writeDeviceResp(w, codeBadParam, "method not allowed", nil)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	now := time.Now()

	s.cfgMu.RLock()
	version := s.config.Version
	authPort := s.config.Port
	devicePort := s.config.DevicePort
	managePort := s.config.ManagePort
	s.cfgMu.RUnlock()
	if version == "" {
		version = "dev"
	}

	dbInfo := map[string]interface{}{"type": s.db.Dialector.Name(), "ok": false}
	if sqlDB, err := s.db.DB(); err == nil {
		if err := sqlDB.PingContext(ctx); err == nil {
			dbInfo["ok"] = true
		} else {
			dbInfo["error"] = err.Error()
		}
	} else {
		dbInfo["error"] = err.Error()
	}

	var radiusInfo map[string]interface{}
	if s.radiusCtl != nil {
		radiusInfo = s.radiusCtl.Info()
	}

	body := map[string]interface{}{
		"service": serviceStatusService{
			Name:             "frps-helper",
			Version:          version,
			StartedAt:        s.startedAt,
			UptimeSeconds:    int64(now.Sub(s.startedAt).Seconds()),
			Goroutines:       runtime.NumGoroutine(),
			MemoryAllocBytes: ms.Alloc,
			MemorySysBytes:   ms.Sys,
		},
		"runtime": serviceStatusRuntime{
			OnlineDevices: s.mgr.SessionCount(),
			ClientCount:   s.mgr.ClientCount(),
			Database:      dbInfo,
			Radius:        radiusInfo,
			AuthPort:      authPort,
			DevicePort:    devicePort,
			ManagePort:    managePort,
		},
		"frps": s.probeFrps(ctx),
	}

	s.writeDeviceResp(w, 0, "ok", body)
}

// probeFrps 通过 FRPS dashboard API 获取版本、客户端与流量概况。
// 任何失败都只体现在 frps 段（Reachable=false），不影响状态接口整体成功。
func (s *Server) probeFrps(ctx context.Context) frpsSummary {
	s.cfgMu.RLock()
	addr := strings.TrimSpace(s.config.FrpsAdminAddr)
	user := s.config.FrpsAdmin
	password := s.config.FrpsPassword
	s.cfgMu.RUnlock()

	if addr == "" {
		addr = defaultFrpsAdminAddr
	}
	if !strings.Contains(addr, "://") {
		addr = "http://" + addr
	}

	summary := frpsSummary{}

	serverInfo, err := s.fetchFrpsJSON(ctx, addr+"/api/serverinfo", user, password)
	if err != nil {
		logger.Warnf("[FRPC] probe frps dashboard failed: %v", err)
		summary.Error = truncateErr(err.Error())
		return summary
	}
	var info struct {
		Version         string `json:"version"`
		BindPort        int    `json:"bindPort"`
		ClientCounts    int    `json:"clientCounts"`
		CurConns        int    `json:"curConns"`
		TotalTrafficIn  int64  `json:"totalTrafficIn"`
		TotalTrafficOut int64  `json:"totalTrafficOut"`
	}
	if err := json.Unmarshal(serverInfo, &info); err != nil {
		summary.Error = fmt.Sprintf("decode serverinfo: %v", err)
		return summary
	}

	summary.Reachable = true
	summary.Version = info.Version
	summary.BindPort = info.BindPort
	summary.ClientCounts = info.ClientCounts
	summary.OnlineClients = info.ClientCounts
	summary.CurConns = info.CurConns
	summary.TotalTrafficIn = info.TotalTrafficIn
	summary.TotalTrafficOut = info.TotalTrafficOut

	// /api/clients 提供在线标记；失败时沿用 serverinfo 的 clientCounts。
	if raw, err := s.fetchFrpsJSON(ctx, addr+"/api/clients", user, password); err == nil {
		var clients []struct {
			Online bool `json:"online"`
		}
		if err := json.Unmarshal(raw, &clients); err == nil {
			online := 0
			for _, c := range clients {
				if c.Online {
					online++
				}
			}
			summary.OnlineClients = online
		}
	}
	return summary
}

// fetchFrpsJSON 使用 BasicAuth 请求 FRPS dashboard，返回响应体。
func (s *Server) fetchFrpsJSON(ctx context.Context, url, user, password string) ([]byte, error) {
	reqCtx, cancel := context.WithTimeout(ctx, frpsProbeTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	if user != "" || password != "" {
		req.SetBasicAuth(user, password)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("frps dashboard http %d", resp.StatusCode)
	}
	return data, nil
}

// truncateErr 限制错误信息长度，避免状态接口返回超长文本。
func truncateErr(s string) string {
	const maxLen = 120
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

// ---------- Prometheus /metrics 运行时刷新 ----------

// RefreshMetrics 在每次 /metrics 抓取前刷新依赖运行时状态的 Gauge：
// 在线设备数、注册设备总数（按状态）、DB 连接池与可达性、RADIUS 在线会话数、
// FRPS dashboard 聚合值。ctx 由 metrics.Handler 提供（500ms 超时）。
func (s *Server) RefreshMetrics(ctx context.Context) {
	metrics.DeviceOnline.Set(float64(s.mgr.SessionCount()))
	s.refreshDeviceTotal()
	s.refreshDBMetrics(ctx)
	s.refreshAcctSessions()
	s.refreshFrpsMetrics(ctx)
}

// refreshDeviceTotal 按状态聚合注册设备总数（不统计已删除记录）。
func (s *Server) refreshDeviceTotal() {
	type row struct {
		Status string
		Count  int64
	}
	var rows []row
	if err := s.db.Model(&models.Device{}).
		Where("deleted_at IS NULL").
		Select("status, count(*) as count").
		Group("status").
		Scan(&rows).Error; err != nil {
		logger.Warnf("[FRPC METRICS] device total query failed: %v", err)
		return
	}
	metrics.DeviceTotal.Reset()
	for _, r := range rows {
		if r.Status == "" {
			continue
		}
		metrics.DeviceTotal.WithLabelValues(r.Status).Set(float64(r.Count))
	}
}

// refreshDBMetrics 刷新 DB 连接池状态与可达性。
func (s *Server) refreshDBMetrics(ctx context.Context) {
	sqlDB, err := s.db.DB()
	if err != nil {
		metrics.DbPingSuccess.Set(0)
		return
	}
	st := sqlDB.Stats()
	metrics.DbOpenConnections.Set(float64(st.OpenConnections))
	metrics.DbIdleConnections.Set(float64(st.Idle))
	metrics.DbInUseConnections.Set(float64(st.InUse))
	metrics.DbWaitCount.Set(float64(st.WaitCount))
	if err := sqlDB.PingContext(ctx); err == nil {
		metrics.DbPingSuccess.Set(1)
	} else {
		metrics.DbPingSuccess.Set(0)
	}
}

// refreshAcctSessions 刷新 RADIUS 在线记账会话数（当前会话表行数，
// Stop/超时归档后即删除，因此行数等于在线会话数）。
func (s *Server) refreshAcctSessions() {
	var cnt int64
	if err := s.db.Model(&models.RadiusAcctSession{}).Count(&cnt).Error; err != nil {
		logger.Warnf("[FRPC METRICS] acct sessions count failed: %v", err)
		cnt = 0
	}
	metrics.RadiusAcctOnlineSessions.Set(float64(cnt))
}

// refreshFrpsMetrics 通过 FRPS dashboard API 刷新聚合指标。
func (s *Server) refreshFrpsMetrics(ctx context.Context) {
	summary := s.probeFrps(ctx)
	if summary.Reachable {
		metrics.FrpsReachable.Set(1)
		if summary.Version != "" {
			metrics.FrpsVersionInfo.Reset()
			metrics.FrpsVersionInfo.WithLabelValues(summary.Version).Set(1)
		}
		metrics.FrpsClientsOnline.Set(float64(summary.OnlineClients))
		metrics.FrpsClientsTotal.Set(float64(summary.ClientCounts))
		metrics.FrpsConnsCurrent.Set(float64(summary.CurConns))
		metrics.FrpsTrafficInBytes.Set(float64(summary.TotalTrafficIn))
		metrics.FrpsTrafficOutBytes.Set(float64(summary.TotalTrafficOut))
		return
	}
	metrics.FrpsReachable.Set(0)
}
