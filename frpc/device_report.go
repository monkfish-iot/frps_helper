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
	"time"

	"frps_helper/models"
)

// DeviceReporter 设备在线上报器（main.go 注入，可为 nil）。
// class=1 只有 update / stop 两类事件。
type DeviceReporter interface {
	EnqueueUpdate(dev *models.Device, now time.Time)
	EnqueueStop(dev *models.Device, now time.Time)
}

// SetDeviceReporter 注入设备在线上报器；r 为 nil 时关闭上报。
func (s *Server) SetDeviceReporter(r DeviceReporter) {
	s.deviceReporter = r
}
