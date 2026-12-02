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

package database

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"frps_helper/models"
	"frps_helper/pkg/logger"

	"github.com/glebarez/sqlite"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

// newDBLogger 返回 Warn 级别 GORM 日志器。
// 业务代码普遍用 ErrRecordNotFound 做“不存在则创建”判断，属正常控制流，
// 若不忽略会在热点路径（如 wifiagent 批次幂等查询）持续刷 error 日志。
func newDBLogger() gormlogger.Interface {
	return gormlogger.New(log.New(os.Stdout, "\r\n", log.LstdFlags), gormlogger.Config{
		SlowThreshold:             time.Second,
		LogLevel:                  gormlogger.Warn,
		IgnoreRecordNotFoundError: true,
		Colorful:                  false,
	})
}

type DatabaseConfig struct {
	Type         string
	File         string
	Host         string
	Port         int
	Username     string
	Password     string
	Database     string
	SSLMode      string
	MaxIdleConns int
	MaxOpenConns int
}

var DB *gorm.DB

func InitDB(config *DatabaseConfig) (*gorm.DB, error) {
	var db *gorm.DB
	var err error

	dbType := config.Type
	if dbType == "" {
		dbType = "sqlite"
	}

	switch dbType {
	case "sqlite":
		dbFile := config.File
		if dbFile == "" {
			dbFile = "./data/frps_helper.db"
		}
		// 确保目录存在
		if dir := filepath.Dir(dbFile); dir != "" && dir != "." {
			if mkErr := os.MkdirAll(dir, 0o755); mkErr != nil {
				return nil, fmt.Errorf("create db directory %s: %w", dir, mkErr)
			}
		}
		db, err = gorm.Open(sqlite.Open(dbFile), &gorm.Config{
			Logger: newDBLogger(),
		})
	case "postgres":
		dsn := fmt.Sprintf(
			"host=%s port=%d user=%s password=%s dbname=%s sslmode=%s",
			config.Host, config.Port, config.Username,
			config.Password, config.Database, config.SSLMode,
		)
		db, err = gorm.Open(postgres.Open(dsn), &gorm.Config{
			Logger:      newDBLogger(),
			PrepareStmt: true,
		})
	default:
		return nil, fmt.Errorf("unsupported database type: %s", dbType)
	}

	if err != nil {
		return nil, err
	}

	sqlDB, _ := db.DB()
	if config.MaxIdleConns > 0 {
		sqlDB.SetMaxIdleConns(config.MaxIdleConns)
	}
	if config.MaxOpenConns > 0 {
		sqlDB.SetMaxOpenConns(config.MaxOpenConns)
	}
	// SQLite 为单写者模型：多连接并发写会在 COMMIT 阶段抢锁触发 SQLITE_BUSY，
	// 且失败连接可能残留未回滚事务，最终表现为整库 database is locked。
	// 限制连接池为 1，让进程内读写天然串行，避免该故障。
	if dbType == "sqlite" {
		sqlDB.SetMaxOpenConns(1)
		sqlDB.SetMaxIdleConns(1)
	}

	// 自动迁移表结构（幂等，只增不减）
	if err := db.AutoMigrate(
		&models.Device{},
		&models.DeviceMetric{},
		&models.DevicePubkey{},
		&models.DeviceConfigSnapshot{},
		&models.DeviceConfigItem{},
		&models.DeviceConfigPolicy{},
		&models.RadiusAcctSession{},
		&models.RadiusAcctSessionHistory{},
		&models.RadiusConfig{},
		&models.LocalUser{},
		&models.LocalUserTemplate{},
		&models.LocalUserLoginLog{},
		&models.Certificate{},
		&models.CertificateVersion{},
		&models.CertificateBackup{},
		&models.DeviceReportEvent{},
		&models.WADeviceState{},
		&models.WABatch{},
		&models.WAEvent{},
		&models.WAGap{},
		&models.WAConfig{},
		&models.WACommand{},
		&models.WAMetricPoint{},
		&models.WAMetricRegistry{},
		&models.WAAlertRule{},
		&models.WAAlert{},
	); err != nil {
		logger.Errorf("Failed to auto-migrate database schema: %v", err)
	} else {
		logger.Info("Database schema migrated successfully")
	}

	DB = db
	return db, nil
}

func GetDB() *gorm.DB {
	return DB
}
