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

package metrics

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// HTTP 指标与 /metrics 端点封装。

// refreshTimeout 是 /metrics 刷新运行时状态（FRPS probe + DB ping）的总超时。
const refreshTimeout = 500 * time.Millisecond

// HTTPRequests manage server（7443）请求计数。route 为路由模板
// （如 /api/v1/devices、/api/v1/credentials/*）。
var (
	HTTPRequests = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "monkfish_frps_helper_http_requests_total",
			Help: "Manage server HTTP requests by method, route and code",
		},
		[]string{"method", "route", "code"},
	)
	HTTPDuration = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "monkfish_frps_helper_http_request_duration_seconds",
			Help:    "Manage server HTTP request duration",
			Buckets: []float64{0.005, 0.01, 0.05, 0.1, 0.5, 1.0, 5.0},
		},
		[]string{"method", "route"},
	)
	// MetricsGenerationDuration 本次 /metrics 响应生成耗时
	// （含 FRPS lazy probe 与 DB Stats 刷新）
	MetricsGenerationDuration = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "monkfish_frps_helper_metrics_generation_duration_seconds",
			Help: "Duration of the last /metrics generation (including lazy refresh)",
		},
	)
)

func init() {
	Registry.MustRegister(HTTPRequests, HTTPDuration, MetricsGenerationDuration)
}

// Refresher 由 frpc.Server 实现：在生成 /metrics 响应前刷新运行时 Gauge
// （在线设备数、DB 连接池、RADIUS 在线会话、FRPS dashboard 聚合）。
type Refresher interface {
	RefreshMetrics(ctx context.Context)
}

// Handler 返回 /metrics 处理器：先以 refreshTimeout 超时刷新运行时状态，
// 再输出 Registry 中的全部指标。
func Handler(refresher Refresher) http.Handler {
	inner := promhttp.HandlerFor(Registry, promhttp.HandlerOpts{
		ErrorHandling: promhttp.ContinueOnError,
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		if refresher != nil {
			ctx, cancel := context.WithTimeout(r.Context(), refreshTimeout)
			refresher.RefreshMetrics(ctx)
			cancel()
		}
		MetricsGenerationDuration.Set(time.Since(start).Seconds())
		inner.ServeHTTP(w, r)
	})
}

// InstrumentHandler 为 manage server 的 mux 套上请求计数与耗时直方图。
// route label 使用 NormalizeRoute 归一化后的模板，避免高基数。
func InstrumentHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		d := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(d, r)
		route := NormalizeRoute(r.URL.Path)
		HTTPRequests.WithLabelValues(r.Method, route, strconv.Itoa(d.status)).Inc()
		HTTPDuration.WithLabelValues(r.Method, route).Observe(time.Since(start).Seconds())
	})
}

// NormalizeRoute 将 URL 路径归一化为路由模板：
// 超过 4 段的路径截断为前 4 段 + "/*"（如 /api/v1/credentials/{id} → /api/v1/credentials/*）。
func NormalizeRoute(path string) string {
	if path == "" {
		path = "/"
	}
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) > 4 {
		return "/" + strings.Join(parts[:4], "/") + "/*"
	}
	return path
}

// statusWriter 记录响应状态码，供 HTTP 指标使用。
type statusWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (w *statusWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.status = code
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if !w.wroteHeader {
		w.wroteHeader = true
	}
	return w.ResponseWriter.Write(b)
}

// Flush 透传 Flusher（保持 HTTP streaming 兼容）。
func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
