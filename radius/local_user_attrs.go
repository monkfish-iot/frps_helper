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
	"math"

	"layeh.com/radius"
	"layeh.com/radius/rfc2865"

	"frps_helper/models"
)

// Monkfish 厂商私有属性（Vendor-Id 10086），与设备侧 webauthd 解析口径一致：
//
//	子属性 10 In-Rate   bytes/s → user->in_rate（nft ip daddr 限速，即用户下行）
//	子属性 11 Out-Rate  bytes/s → user->out_rate（nft ip saddr 限速，即用户上行）
//	子属性 30 Quota-Data 低 32 位 bytes
//	子属性 31 Quota-Giga-Data 高 32 位（×2^32 bytes）
const (
	monkfishVendorID uint32 = 10086

	vsaInRate         byte = 10
	vsaOutRate        byte = 11
	vsaQuotaDataLow   byte = 30
	vsaQuotaDataHigh  byte = 31
	vsaMaxOnline      byte = 54
	vsaParallelPolicy byte = 55

	mbpsToBytesPerSec uint64 = 125000  // 1 Mbps = 125000 bytes/s
	mbToBytes         uint64 = 1048576 // 1 MB = 2^20 bytes
)

// monkfishVSAItem 一条待打包的厂商整数子属性。
type monkfishVSAItem struct {
	typ byte
	val uint32
}

// appendMonkfishVSAs 把若干整数子属性按给定顺序打包成一条
// Vendor-Specific(26) 追加到回包。空列表不产生任何属性。
func appendMonkfishVSAs(reply *radius.Packet, items []monkfishVSAItem) {
	if reply == nil || len(items) == 0 {
		return
	}

	var vsaValue radius.Attribute
	for _, it := range items {
		sub, err := radius.NewTLV(it.typ, radius.NewInteger(it.val))
		if err != nil {
			return
		}
		vsaValue = append(vsaValue, sub...)
	}
	vsa, err := radius.NewVendorSpecific(monkfishVendorID, vsaValue)
	if err != nil {
		return
	}
	reply.Add(rfc2865.VendorSpecific_Type, vsa)
}

// applyLocalUserAttributes 把本地用户的网络策略写入 Access-Accept。
// 所有值为 0 的属性不下发，保证未配置用户的回包与改造前一致。
func applyLocalUserAttributes(reply *radius.Packet, u *models.LocalUser) {
	if reply == nil || u == nil {
		return
	}

	// 标准属性：单次会话最长在线时长 / 空闲超时
	if u.SessionTimeoutSec > 0 {
		_ = rfc2865.SessionTimeout_Add(reply, rfc2865.SessionTimeout(u.SessionTimeoutSec))
	}
	if u.IdleTimeoutSec > 0 {
		_ = rfc2865.IdleTimeout_Add(reply, rfc2865.IdleTimeout(u.IdleTimeoutSec))
	}

	// 厂商属性：多个 TLV 打包进同一条 Vendor-Specific(26)
	items := make([]monkfishVSAItem, 0, 6)
	if u.DownRateMbps > 0 {
		if b := rateBytesPerSec(u.DownRateMbps); b > 0 && b <= math.MaxUint32 {
			items = append(items, monkfishVSAItem{vsaInRate, uint32(b)})
		}
	}
	if u.UpRateMbps > 0 {
		if b := rateBytesPerSec(u.UpRateMbps); b > 0 && b <= math.MaxUint32 {
			items = append(items, monkfishVSAItem{vsaOutRate, uint32(b)})
		}
	}
	if u.DataQuotaMB > 0 {
		quotaBytes := uint64(u.DataQuotaMB) * mbToBytes
		items = append(items,
			monkfishVSAItem{vsaQuotaDataLow, uint32(quotaBytes)},
			monkfishVSAItem{vsaQuotaDataHigh, uint32(quotaBytes >> 32)})
	}
	items = appendOnlinePolicyItems(items, u.MaxOnline, u.OnlineConflictPolicy)

	appendMonkfishVSAs(reply, items)
}

// appendOnlinePolicyItems 追加并发会话策略子属性（54/55）。
// maxOnline 为 0 表示不限制，不产生任何属性。
func appendOnlinePolicyItems(items []monkfishVSAItem, maxOnline, policy uint32) []monkfishVSAItem {
	if maxOnline == 0 {
		return items
	}
	return append(items,
		monkfishVSAItem{vsaMaxOnline, maxOnline},
		monkfishVSAItem{vsaParallelPolicy, policy})
}

// rateBytesPerSec 把 Mbps 换算为 webauthd / nft 使用的 bytes/second。
// 用 uint64 中间量，避免配置上限附近溢出；超过 uint32 由调用方跳过下发。
func rateBytesPerSec(mbps uint32) uint64 {
	return uint64(mbps) * mbpsToBytesPerSec
}
