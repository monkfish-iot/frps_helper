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
	"time"

	"layeh.com/radius"

	"frps_helper/internal/metrics"
)

// recordingWriter 包装 radius.ResponseWriter，记录实际写回的响应码，
// 用于在 handler 出口统一判定 accept/reject/error。
type recordingWriter struct {
	radius.ResponseWriter
	code    radius.Code
	written bool
}

func (rw *recordingWriter) Write(p *radius.Packet) error {
	rw.code = p.Code
	rw.written = true
	return rw.ResponseWriter.Write(p)
}

// authResult 将记录到的响应码映射为指标 result 标签。
func (rw *recordingWriter) authResult() string {
	if !rw.written {
		// 未回包：上游不可达等，NAS 按自身超时重传
		return "error"
	}
	switch rw.code {
	case radius.CodeAccessAccept:
		return "accept"
	case radius.CodeAccessReject:
		return "reject"
	default:
		return "error"
	}
}

// acctResult 将记录到的响应码映射为记账指标 result 标签。
func (rw *recordingWriter) acctResult() string {
	if rw.written && rw.code == radius.CodeAccountingResponse {
		return "ok"
	}
	return "error"
}

// observeAuth 打点一次认证请求。
func observeAuth(start time.Time, source, result string) {
	metrics.RadiusAuthRequestsTotal.WithLabelValues(source, result).Inc()
	metrics.RadiusAuthDuration.WithLabelValues(source).Observe(time.Since(start).Seconds())
}

// observeAcct 打点一次记账请求。
func observeAcct(start time.Time, stage, result string) {
	metrics.RadiusAcctRequestsTotal.WithLabelValues(stage, result).Inc()
	metrics.RadiusAcctDuration.Observe(time.Since(start).Seconds())
}
