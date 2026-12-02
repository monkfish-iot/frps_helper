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
	"net/http"
	"net/url"
	"strings"
	"time"

	"frps_helper/models"
	"frps_helper/pkg/logger"

	"gorm.io/gorm"
)

// 指标采样粒度与保留策略：
//   - 原始 60s 保留 7 天；
//   - 5 分钟聚合（300s）保留 90 天；
//   - 1 小时聚合（3600s）保留 1 年。
const (
	metricResolutionRaw = 60
	metricResolution5m  = 300
	metricResolution1h  = 3600

	metricRawRetention = 7 * 24 * time.Hour
	metric5mRetention  = 90 * 24 * time.Hour
	metric1hRetention  = 365 * 24 * time.Hour

	// 单次查询返回的最大点数（超出时服务端降采样）。
	metricMaxPoints = 500
)

// metricRangeSpec 时间范围 → 展示跨度与首选采样粒度。
var metricRangeSpecs = map[string]struct {
	span time.Duration
	res  int
}{
	"realtime": {10 * time.Minute, metricResolutionRaw},
	"5m":       {5 * time.Minute, metricResolutionRaw},
	"1h":       {time.Hour, metricResolutionRaw},
	"24h":      {24 * time.Hour, metricResolution5m},
	"7d":       {7 * 24 * time.Hour, metricResolution5m},
	"30d":      {30 * 24 * time.Hour, metricResolution1h},
	"1y":       {365 * 24 * time.Hour, metricResolution1h},
}

// statusSnapshot 与 statusRequest 的数值字段对应，用于从 additional_data 回填离线点。
type statusSnapshot struct {
	CPUTemp    float64 `json:"cpu_temp"`
	MemTotal   uint64  `json:"mem_total"`
	MemFree    uint64  `json:"mem_free"`
	DiskTotal  uint64  `json:"disk_total"`
	DiskFree   uint64  `json:"disk_free"`
	NetRxBytes uint64  `json:"net_rx_bytes"`
	NetTxBytes uint64  `json:"net_tx_bytes"`
}

func (s statusSnapshot) empty() bool {
	return s.CPUTemp == 0 && s.MemTotal == 0 && s.MemFree == 0 &&
		s.DiskTotal == 0 && s.DiskFree == 0 && s.NetRxBytes == 0 && s.NetTxBytes == 0
}

// recordDeviceMetric 设备状态上报时写入 60s 采样点（同一分钟内重复上报以首条为准）。
// 失败只记录告警，不阻断设备上报流程。
func (s *Server) recordDeviceMetric(deviceID string, st statusRequest, now time.Time) {
	snap := statusSnapshot{
		CPUTemp:    st.CPUTemp,
		MemTotal:   st.MemTotal,
		MemFree:    st.MemFree,
		DiskTotal:  st.DiskTotal,
		DiskFree:   st.DiskFree,
		NetRxBytes: st.NetRxBytes,
		NetTxBytes: st.NetTxBytes,
	}
	if snap.empty() {
		return // 未解析到有效状态体（如上报体解析失败），不写入空点
	}
	m := models.DeviceMetric{
		DeviceID:   deviceID,
		Resolution: metricResolutionRaw,
		TS:         now.Unix() / metricResolutionRaw * metricResolutionRaw,
		CPUTemp:    st.CPUTemp,
		MemTotal:   st.MemTotal,
		MemFree:    st.MemFree,
		DiskTotal:  st.DiskTotal,
		DiskFree:   st.DiskFree,
		NetRxBytes: st.NetRxBytes,
		NetTxBytes: st.NetTxBytes,
		Online:     1,
	}
	if err := insertMetricPoint(s.db, m); err != nil {
		logger.Warnf("[FRPC METRICS] record failed: device_id=%s err=%v", deviceID, err)
	}
}

// recordOfflineMetric 设备心跳超时转离线时补一个 online=0 的采样点，
// 指标值沿用最后一次上报快照，便于趋势图区分在线/离线区间。
func (s *Server) recordOfflineMetric(deviceID string, raw []byte) {
	var snap statusSnapshot
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &snap)
	}
	if snap.empty() {
		return
	}
	now := time.Now()
	m := models.DeviceMetric{
		DeviceID:   deviceID,
		Resolution: metricResolutionRaw,
		TS:         now.Unix() / metricResolutionRaw * metricResolutionRaw,
		CPUTemp:    snap.CPUTemp,
		MemTotal:   snap.MemTotal,
		MemFree:    snap.MemFree,
		DiskTotal:  snap.DiskTotal,
		DiskFree:   snap.DiskFree,
		NetRxBytes: snap.NetRxBytes,
		NetTxBytes: snap.NetTxBytes,
		Online:     0,
	}
	if err := insertMetricPoint(s.db, m); err != nil {
		logger.Warnf("[FRPC METRICS] record offline point failed: device_id=%s err=%v", deviceID, err)
	}
}

// insertMetricPoint 插入采样点（同一 device_id+resolution+ts 已存在时忽略）。
// 直接 Exec 避免 GORM 对 SQLite 追加 RETURNING id 导致冲突时无行可扫的告警。
func insertMetricPoint(db *gorm.DB, m models.DeviceMetric) error {
	const q = `INSERT INTO device_metrics
		(device_id, resolution, ts, cpu_temp, mem_total, mem_free, disk_total, disk_free, net_rx_bytes, net_tx_bytes, online)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (device_id, resolution, ts) DO NOTHING`
	return db.Exec(q, m.DeviceID, m.Resolution, m.TS, m.CPUTemp, m.MemTotal, m.MemFree,
		m.DiskTotal, m.DiskFree, m.NetRxBytes, m.NetTxBytes, m.Online).Error
}

// startMetricsWorker 启动后台聚合与清理任务（随进程 ctx 退出）。
func (s *Server) startMetricsWorker(ctx context.Context) {
	go func() {
		s.runMetricAggregation(time.Now())
		aggTicker := time.NewTicker(5 * time.Minute)
		cleanTicker := time.NewTicker(24 * time.Hour)
		defer aggTicker.Stop()
		defer cleanTicker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-aggTicker.C:
				s.runMetricAggregation(time.Now())
			case <-cleanTicker.C:
				s.cleanupMetricHistory(time.Now())
			}
		}
	}()
}

// runMetricAggregation 将 60s 点聚合成 300s、300s 聚合成 3600s（幂等，历史窗口可重复执行）。
func (s *Server) runMetricAggregation(now time.Time) {
	// 60s → 300s：回补最近 2 小时
	from := now.Add(-2 * time.Hour).Unix()
	to := metricBucketStart(now, metricResolution5m)
	if err := s.aggregateMetrics(metricResolutionRaw, metricResolution5m, from, to); err != nil {
		logger.Warnf("[FRPC METRICS] aggregate 60s->300s failed: %v", err)
	}
	// 300s → 3600s：回补最近 48 小时
	from = now.Add(-48 * time.Hour).Unix()
	to = metricBucketStart(now, metricResolution1h)
	if err := s.aggregateMetrics(metricResolution5m, metricResolution1h, from, to); err != nil {
		logger.Warnf("[FRPC METRICS] aggregate 300s->3600s failed: %v", err)
	}
}

func metricBucketStart(t time.Time, resolution int) int64 {
	sec := int64(resolution)
	return t.Unix() / sec * sec
}

// aggregateMetrics 用 (ts/resolution) 桶聚合源粒度数据写入目标粒度。
// net_*_bytes 取桶内最大值（累计值），容量取最大值，温度/空闲量取平均，在线状态取最大值。
func (s *Server) aggregateMetrics(srcRes, dstRes int, from, to int64) error {
	const q = `INSERT INTO device_metrics
		(device_id, resolution, ts, cpu_temp, mem_total, mem_free, disk_total, disk_free, net_rx_bytes, net_tx_bytes, online)
		SELECT device_id, ?, (ts / ?) * ?, AVG(cpu_temp), MAX(mem_total),
		       CAST(AVG(mem_free) AS BIGINT), MAX(disk_total), CAST(AVG(disk_free) AS BIGINT),
		       MAX(net_rx_bytes), MAX(net_tx_bytes), MAX(online)
		FROM device_metrics
		WHERE resolution = ? AND ts >= ? AND ts < ?
		GROUP BY device_id, ts / ?
		ON CONFLICT (device_id, resolution, ts) DO NOTHING`
	return s.db.Exec(q, dstRes, dstRes, dstRes, srcRes, from, to, dstRes).Error
}

// cleanupMetricHistory 按分层保留策略删除过期采样点。
func (s *Server) cleanupMetricHistory(now time.Time) {
	policies := []struct {
		res  int
		keep time.Duration
	}{
		{metricResolutionRaw, metricRawRetention},
		{metricResolution5m, metric5mRetention},
		{metricResolution1h, metric1hRetention},
	}
	for _, p := range policies {
		cutoff := now.Add(-p.keep).Unix()
		res := s.db.Where("resolution = ? AND ts < ?", p.res, cutoff).Delete(&models.DeviceMetric{})
		if res.Error != nil {
			logger.Warnf("[FRPC METRICS] cleanup resolution=%ds failed: %v", p.res, res.Error)
			continue
		}
		if res.RowsAffected > 0 {
			logger.Infof("[FRPC METRICS] cleaned %d point(s) resolution=%ds", res.RowsAffected, p.res)
		}
	}
}

// ---------- 查询接口 ----------

// metricPoint 是北向指标查询的单点响应（速率为相邻累计值差分）。
type metricPoint struct {
	TS         int64   `json:"ts"`
	CPUTemp    float64 `json:"cpu_temp"`
	MemTotal   uint64  `json:"mem_total"`
	MemFree    uint64  `json:"mem_free"`
	DiskTotal  uint64  `json:"disk_total"`
	DiskFree   uint64  `json:"disk_free"`
	NetRxBytes uint64  `json:"net_rx_bytes"`
	NetTxBytes uint64  `json:"net_tx_bytes"`
	NetRxRate  float64 `json:"net_rx_rate"`
	NetTxRate  float64 `json:"net_tx_rate"`
	Online     int     `json:"online"`
}

// handleDeviceMetrics GET /api/v1/devices/metrics/{device_id}?range=realtime|5m|1h|24h|7d|30d|1y
func (s *Server) handleDeviceMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.writeDeviceResp(w, codeBadParam, "method not allowed", nil)
		return
	}
	deviceID := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/devices/metrics/"), "/")
	if unescaped, err := url.PathUnescape(deviceID); err == nil {
		deviceID = unescaped
	}
	if deviceID == "" {
		s.writeDeviceResp(w, codeBadParam, "device_id is required", nil)
		return
	}

	rng := strings.TrimSpace(r.URL.Query().Get("range"))
	if rng == "" {
		rng = "24h"
	}
	spec, ok := metricRangeSpecs[rng]
	if !ok {
		s.writeDeviceResp(w, codeBadParam, "invalid range: "+rng, nil)
		return
	}

	now := time.Now()
	from := now.Add(-spec.span).Unix()
	res := pickMetricResolution(spec.span, spec.res)

	rows, err := s.queryMetricPoints(deviceID, res, from, now.Unix())
	if err != nil {
		logger.Errorf("[FRPC METRICS] query failed: device_id=%s range=%s err=%v", deviceID, rng, err)
		s.writeDeviceResp(w, codeInternal, "query metrics failed", nil)
		return
	}
	// 聚合粒度暂无数据时回退原始 60s 点（例如刚部署/刚开机，尚未完成首次聚合）
	if len(rows) == 0 && res > metricResolutionRaw {
		res = metricResolutionRaw
		if rows, err = s.queryMetricPoints(deviceID, res, from, now.Unix()); err != nil {
			logger.Errorf("[FRPC METRICS] query fallback failed: device_id=%s err=%v", deviceID, err)
			s.writeDeviceResp(w, codeInternal, "query metrics failed", nil)
			return
		}
	}

	points := make([]metricPoint, 0, len(rows))
	for _, m := range rows {
		points = append(points, metricPoint{
			TS:         m.TS,
			CPUTemp:    m.CPUTemp,
			MemTotal:   m.MemTotal,
			MemFree:    m.MemFree,
			DiskTotal:  m.DiskTotal,
			DiskFree:   m.DiskFree,
			NetRxBytes: m.NetRxBytes,
			NetTxBytes: m.NetTxBytes,
			Online:     m.Online,
		})
	}
	points = downsampleMetricPoints(points, metricMaxPoints)
	fillMetricRates(points)

	s.writeDeviceResp(w, codeOK, "ok", map[string]interface{}{
		"device_id":  deviceID,
		"range":      rng,
		"resolution": res,
		"from":       from,
		"to":         now.Unix(),
		"points":     points,
	})
}

// queryMetricPoints 查询指定粒度与时间范围的点（按时间升序）。
func (s *Server) queryMetricPoints(deviceID string, res int, from, to int64) ([]models.DeviceMetric, error) {
	var rows []models.DeviceMetric
	err := s.db.Where("device_id = ? AND resolution = ? AND ts >= ? AND ts <= ?",
		deviceID, res, from, to).Order("ts ASC").Find(&rows).Error
	return rows, err
}

// pickMetricResolution 在首选粒度不足以控制点数时逐级放宽到 300s / 3600s。
func pickMetricResolution(span time.Duration, preferred int) int {
	for _, res := range []int{preferred, metricResolution5m, metricResolution1h} {
		if res < preferred {
			continue
		}
		if int(span.Seconds())/res <= metricMaxPoints {
			return res
		}
	}
	return metricResolution1h
}

// downsampleMetricPoints 按相邻分组平均降采样到不超过 max 点；
// 累计收发字节取组内最后值，保证速率差分仍然正确。
func downsampleMetricPoints(pts []metricPoint, max int) []metricPoint {
	if len(pts) <= max {
		return pts
	}
	step := (len(pts) + max - 1) / max
	out := make([]metricPoint, 0, max)
	for i := 0; i < len(pts); i += step {
		end := i + step
		if end > len(pts) {
			end = len(pts)
		}
		chunk := pts[i:end]
		p := chunk[len(chunk)-1]
		var cpu, memFree, diskFree float64
		for _, c := range chunk {
			cpu += c.CPUTemp
			memFree += float64(c.MemFree)
			diskFree += float64(c.DiskFree)
		}
		n := float64(len(chunk))
		p.CPUTemp = cpu / n
		p.MemFree = uint64(memFree / n)
		p.DiskFree = uint64(diskFree / n)
		p.MemTotal = chunk[len(chunk)-1].MemTotal
		p.DiskTotal = chunk[len(chunk)-1].DiskTotal
		p.NetRxBytes = chunk[len(chunk)-1].NetRxBytes
		p.NetTxBytes = chunk[len(chunk)-1].NetTxBytes
		p.NetRxRate = 0
		p.NetTxRate = 0
		out = append(out, p)
	}
	return out
}

// fillMetricRates 按相邻累计字节差与时间差计算收发速率（bytes/s），负值（计数回绕/重置）记 0。
func fillMetricRates(pts []metricPoint) {
	for i := 1; i < len(pts); i++ {
		prev, cur := pts[i-1], pts[i]
		dt := float64(cur.TS - prev.TS)
		if dt <= 0 {
			continue
		}
		if cur.NetRxBytes >= prev.NetRxBytes {
			pts[i].NetRxRate = float64(cur.NetRxBytes-prev.NetRxBytes) / dt
		}
		if cur.NetTxBytes >= prev.NetTxBytes {
			pts[i].NetTxRate = float64(cur.NetTxBytes-prev.NetTxBytes) / dt
		}
	}
}
