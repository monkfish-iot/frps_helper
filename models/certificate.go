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

import "time"

// Certificate 当前生效的证书槽位（每个 purpose 一行）。
//
// 存储优先级：本表（source=db）> config.yaml 指定文件（source=file）
// > 运行时自签（source=generated，仅 https）> 缺失（ca/server-auth fail-closed）。
// purpose 取值：ca / server-auth / https；另有内部用途 ca-previous
// （CA 轮换后保留的旧私钥，用于解密存量设备密码，不出现在列表接口中）。
type Certificate struct {
	ID      uint   `json:"id" gorm:"column:id;primaryKey"`
	Purpose string `json:"purpose" gorm:"column:purpose;size:32;uniqueIndex;not null"`

	CertPEM  string `json:"cert_pem" gorm:"column:cert_pem;type:text"`
	ChainPEM string `json:"chain_pem" gorm:"column:chain_pem;type:text"`
	KeyPEM   string `json:"key_pem" gorm:"column:key_pem;type:text"`

	// 来源：db（本表）/ file（配置文件）/ generated（运行时自签）
	Source  string `json:"source" gorm:"column:source;size:16;not null;default:db"`
	Version int    `json:"version" gorm:"column:version;not null;default:0"`

	Subject           string    `json:"subject" gorm:"column:subject;size:255"`
	Issuer            string    `json:"issuer" gorm:"column:issuer;size:255"`
	Serial            string    `json:"serial" gorm:"column:serial;size:128"`
	KeyType           string    `json:"key_type" gorm:"column:key_type;size:16"`
	KeyBits           int       `json:"key_bits" gorm:"column:key_bits"`
	NotBefore         time.Time `json:"not_before" gorm:"column:not_before"`
	NotAfter          time.Time `json:"not_after" gorm:"column:not_after"`
	SANs              string    `json:"sans" gorm:"column:sans;type:text"`
	FingerprintSHA256 string    `json:"fingerprint_sha256" gorm:"column:fingerprint_sha256;size:95"`
	SPKISHA256        string    `json:"spki_sha256" gorm:"column:spki_sha256;size:95"`

	// 状态：active（已生效）/ unapplied（已落库未生效）/ apply_failed（生效失败）
	Status    string     `json:"status" gorm:"column:status;size:16;not null;default:unapplied"`
	LastError string     `json:"last_error" gorm:"column:last_error;type:text"`
	Comment   string     `json:"comment" gorm:"column:comment;size:255"`
	AppliedAt *time.Time `json:"applied_at" gorm:"column:applied_at"`

	CreatedAt time.Time `json:"created_at" gorm:"column:created_at;autoCreateTime"`
	UpdatedAt time.Time `json:"updated_at" gorm:"column:updated_at;autoUpdateTime"`
}

func (Certificate) TableName() string { return "certificates" }

// CertificateVersion 证书历史版本（用于回滚）。
// 每个槽位保留最近若干版本（默认 10），超出后按时间清理。
type CertificateVersion struct {
	ID      uint   `json:"id" gorm:"column:id;primaryKey"`
	Purpose string `json:"purpose" gorm:"column:purpose;size:32;index"`
	Version int    `json:"version" gorm:"column:version;not null;default:0"`

	CertPEM  string `json:"cert_pem" gorm:"column:cert_pem;type:text"`
	ChainPEM string `json:"chain_pem" gorm:"column:chain_pem;type:text"`
	KeyPEM   string `json:"key_pem" gorm:"column:key_pem;type:text"`

	FingerprintSHA256 string    `json:"fingerprint_sha256" gorm:"column:fingerprint_sha256;size:95"`
	Comment           string    `json:"comment" gorm:"column:comment;size:255"`
	CreatedAt         time.Time `json:"created_at" gorm:"column:created_at;autoCreateTime"`
}

func (CertificateVersion) TableName() string { return "certificate_versions" }

// CertificateBackup 证书/CA 变更前的备份快照。
//
// 每次替换、删除、回滚、恢复前自动生成一条，保留被覆盖的实际材料
// （DB 记录或配置文件/自签的运行时材料）。恢复时先备份当前材料再回写。
// 每个槽位最新的一条备份受保护，只允许恢复、不允许删除。
type CertificateBackup struct {
	ID      uint   `json:"id" gorm:"column:id;primaryKey"`
	Purpose string `json:"purpose" gorm:"column:purpose;size:32;index;not null"`

	CertPEM  string `json:"cert_pem" gorm:"column:cert_pem;type:text"`
	ChainPEM string `json:"chain_pem" gorm:"column:chain_pem;type:text"`
	KeyPEM   string `json:"key_pem" gorm:"column:key_pem;type:text"`

	// 备份时该槽位的来源与版本（source=db 时 version 为 DB 版本号）。
	Source  string `json:"source" gorm:"column:source;size:16"`
	Version int    `json:"version" gorm:"column:version;not null;default:0"`

	Subject           string     `json:"subject" gorm:"column:subject;size:255"`
	NotAfter          *time.Time `json:"not_after" gorm:"column:not_after"`
	FingerprintSHA256 string     `json:"fingerprint_sha256" gorm:"column:fingerprint_sha256;size:95"`

	// 触发动作：put / delete / rollback / restore / clear_previous_ca
	Trigger string `json:"trigger" gorm:"column:trigger;size:32"`
	Comment string `json:"comment" gorm:"column:comment;size:255"`

	CreatedAt time.Time `json:"created_at" gorm:"column:created_at;autoCreateTime"`
}

func (CertificateBackup) TableName() string { return "certificate_backups" }
