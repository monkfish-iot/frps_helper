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

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"frps_helper/config"
	"frps_helper/database"
	"frps_helper/frpc"
	"frps_helper/internal/report"
	"frps_helper/models"
	"frps_helper/pkg/ca"
	"frps_helper/pkg/logger"
	"frps_helper/radius"
	"frps_helper/wifiagent"

	"gorm.io/gorm"
)

// appVersion 产品版本号（与仓库发布标签保持一致）
const appVersion = "0.0.1"

// applyBaseDir 将进程工作目录切换到 dir。
// dir 为空时不切换，沿用当前目录；指定时，配置中的相对路径
// （configs/、ca/、certs/、data/、logs/ 等）均以 dir 为基准。
func applyBaseDir(dir string) error {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil
	}

	abs, err := filepath.Abs(dir)
	if err != nil {
		return fmt.Errorf("resolve base dir %q: %w", dir, err)
	}
	if err := os.MkdirAll(abs, 0o755); err != nil {
		return fmt.Errorf("create base dir %q: %w", abs, err)
	}
	if err := os.Chdir(abs); err != nil {
		return fmt.Errorf("chdir %q: %w", abs, err)
	}
	return nil
}

func main() {
	baseDir := flag.String("d", "", "运行目录：configs/ca/data/certs/logs 等相对路径均以此为基准（默认当前工作目录）")
	configPath := flag.String("config", "configs/config.yaml", "配置文件路径（相对运行目录）")
	reportConfigPath := flag.String("report-config", "configs/report.yaml", "设备在线上报配置文件（不存在则关闭上报）")
	flag.Parse()

	// 0. 应用运行目录（-d 未指定时保持当前目录，相对路径行为不变）
	if err := applyBaseDir(*baseDir); err != nil {
		panic("failed to apply base dir: " + err.Error())
	}

	// 1. 加载配置
	cfg, err := config.LoadConfig(*configPath)
	if err != nil {
		panic("failed to load config: " + err.Error())
	}

	// 2. 初始化日志
	logConfig := &logger.LogConfig{
		Level:      cfg.Log.Level,
		Output:     cfg.Log.Output,
		FilePath:   cfg.Log.FilePath,
		MaxSize:    cfg.Log.MaxSize,
		MaxBackups: cfg.Log.MaxBackups,
		MaxAge:     cfg.Log.MaxAge,
	}
	if logConfig.Level == "" {
		logConfig.Level = "info"
	}
	logger.InitLogger(logConfig)
	logger.Infof("=== frps_helper v%s starting ===", appVersion)
	if wd, err := os.Getwd(); err == nil {
		logger.Infof("base dir: %s (config: %s)", wd, *configPath)
	}

	// 3. 初始化数据库
	dbCfg := &database.DatabaseConfig{
		Type:         cfg.Database.Type,
		File:         cfg.Database.File,
		Host:         cfg.Database.Host,
		Port:         cfg.Database.Port,
		Username:     cfg.Database.Username,
		Password:     cfg.Database.Password,
		Database:     cfg.Database.Database,
		SSLMode:      cfg.Database.SSLMode,
		MaxIdleConns: cfg.Database.MaxIdleConns,
		MaxOpenConns: cfg.Database.MaxOpenConns,
	}
	db, err := database.InitDB(dbCfg)
	if err != nil {
		logger.Fatalf("failed to init database: %v", err)
	}
	logger.Infof("database initialized: type=%s", func() string {
		if dbCfg.Type == "" {
			return "sqlite"
		}
		return dbCfg.Type
	}())

	// 3.2 设备在线上报（class=1）：独立配置文件，默认关闭。
	var deviceReporter *report.Reporter
	if repCfg, err := config.LoadReporterConfig(*reportConfigPath); err != nil {
		logger.Warnf("load report config failed, reporting disabled: %v", err)
	} else if repCfg == nil {
		logger.Infof("device reporting disabled: %s not found", *reportConfigPath)
	} else if !repCfg.Enabled {
		logger.Info("device reporting disabled by config")
	} else if repCfg.BaseURL == "" {
		logger.Warn("device reporting enabled but base_url is empty, reporting disabled")
	} else {
		if repCfg.Token == "" {
			logger.Warn("device reporting enabled but token is empty; the report endpoint will reject reports until configured")
		}
		deviceReporter = report.New(db, repCfg)
		deviceReporter.Start()
		defer deviceReporter.Stop()
		logger.Infof("device reporting enabled: %s (interval=%ds, batch=%dms)",
			repCfg.BaseURL, repCfg.ReportInterval, repCfg.BatchIntervalMS)
	}

	// 3.5 RADIUS 配置分层：radius_configs 表（DB 覆盖层）优先于 config.yaml（文件默认层）。
	// 表为空时把文件配置种子进 DB；此后北向接口只读写 DB，文件 radius 段改动不再生效。
	if radRow, err := models.LoadRadiusConfig(db); err != nil {
		logger.Warnf("load radius config from db failed, fallback to file: %v", err)
	} else if radRow == nil {
		if err := models.SaveRadiusConfig(db, cfg.Radius); err != nil {
			logger.Warnf("seed radius config to db failed: %v (using file config)", err)
		} else {
			logger.Info("radius config seeded from config.yaml into database")
		}
	} else {
		cfg.Radius = radRow.ToConfig()
		logger.Info("radius config loaded from database (overrides config.yaml)")
	}

	// 4. 初始化 CA（best-effort，不阻断启动）
	if err := ca.Init(""); err != nil {
		logger.Warnf("[CA] certificate service not available: %v (skip if ca/ directory not needed)", err)
	}

	// 5. 启动 FRPC 服务
	var frpcServer *frpc.Server
	if !cfg.FRPC.Enable {
		logger.Warn("frpc service is disabled, skipping startup")
		// 即使禁用也保持进程运行（便于仅作为数据库管理工具）
	} else {
		frpcCfg := frpc.Config{
			Enable:          cfg.FRPC.Enable,
			AutoRegister:    cfg.FRPC.AutoRegister,
			Port:            cfg.FRPC.Port,
			AuthBind:        cfg.FRPC.AuthBind,
			AuthWhitelist:   cfg.FRPC.AuthWhitelist,
			FrpsAdmin:       cfg.FRPC.FrpsAdmin,
			FrpsPassword:    cfg.FRPC.FrpsPassword,
			FrpsPort:        cfg.FRPC.FrpsPort,
			FrpsAdminAddr:   cfg.FRPC.FrpsAdminAddr,
			Version:         appVersion,
			DevicePort:      cfg.FRPC.DevicePort,
			ManagePort:      cfg.FRPC.ManagePort,
			ManageBind:      cfg.FRPC.ManageBind,
			ManageWhitelist: cfg.FRPC.ManageWhitelist,
			CredentialQuery: cfg.FRPC.CredentialQuery,
			CredentialToken: cfg.FRPC.CredentialToken,

			MultitenantEnabled: cfg.MultiTenant.Enabled,
			DeviceTLS:          cfg.FRPC.DeviceTLS,
			DeviceCertFile:     cfg.FRPC.DeviceCertFile,
			DeviceKeyFile:      cfg.FRPC.DeviceKeyFile,

			// 双向认证（方案 D 公钥钉扎）
			MutualAuth:       cfg.FRPC.MutualAuth,
			MutualAuthWindow: cfg.FRPC.MutualAuthWindow,
			ServerCertFile:   cfg.FRPC.ServerCertFile,
			ServerKeyFile:    cfg.FRPC.ServerKeyFile,

			XfrpcServerAddr: cfg.FRPC.XfrpcServerAddr,
			XfrpcServerPort: cfg.FRPC.XfrpcServerPort,
			StatusInterval:  cfg.FRPC.StatusInterval,
			SessionTTL:      cfg.FRPC.SessionTTL,
			OfflineTimeout:  cfg.FRPC.OfflineTimeout,

			// 随 join/status 下发的时钟与时区信息
			TZIANA:     cfg.FRPC.TZIANA,
			TZPosix:    cfg.FRPC.TZPosix,
			NTPServers: cfg.FRPC.NTPServers,

			// 随 join 下发的每设备 RADIUS 对接参数
			RadiusAuthEnabled:        cfg.Radius.AuthEnable,
			RadiusAcctEnabled:        cfg.Radius.AcctEnable,
			RadiusAdvertisedServer:   cfg.Radius.AdvertisedServerVal(cfg.FRPC.XfrpcServerAddr),
			RadiusAdvertisedAuthPort: cfg.Radius.AdvertisedAuthPortVal(),
			RadiusAdvertisedAcctPort: cfg.Radius.AdvertisedAcctPortVal(),

			// 遥测告警引擎
			AlertEnabled:  cfg.FRPC.AlertEnabled,
			AlertWebhooks: cfg.FRPC.AlertWebhooks,
			AlertLLM: wifiagent.LLMConfig{
				Enabled:       cfg.FRPC.AlertLLM.Enabled,
				APIURL:        cfg.FRPC.AlertLLM.APIURL,
				APIKey:        cfg.FRPC.AlertLLM.APIKey,
				Model:         cfg.FRPC.AlertLLM.Model,
				TimeoutSec:    cfg.FRPC.AlertLLM.TimeoutSec,
				MaxTokens:     cfg.FRPC.AlertLLM.MaxTokens,
				Temperature:   cfg.FRPC.AlertLLM.Temperature,
				MaxDailyCalls: cfg.FRPC.AlertLLM.MaxDailyCalls,
				Trigger:       cfg.FRPC.AlertLLM.Trigger,
				PromptExtra:   cfg.FRPC.AlertLLM.PromptExtra,
			},
		}

		server := frpc.New(frpcCfg, db)
		frpcServer = server
		if deviceReporter != nil {
			server.SetDeviceReporter(deviceReporter)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		if err := server.Start(ctx); err != nil {
			logger.Fatalf("failed to start frpc server: %v", err)
		}
	}

	// 6. 启动 RADIUS 扩展（设备级认证 + 记账会话记录，独立开关）
	radiusSrv := radius.New(cfg.Radius)
	radiusSrv.SetDeviceAuthenticator(&deviceAuthenticator{db: db})
	radiusSrv.SetDeviceSecretResolver(&deviceAuthenticator{db: db})
	radiusSrv.SetLocalUserRepo(radius.NewLocalUserRepo(db))
	radiusSrv.SetAcctRepo(radius.NewAcctRepo(db))
	radiusCtx, radiusCancel := context.WithCancel(context.Background())
	defer radiusCancel()
	if err := radiusSrv.Start(radiusCtx); err != nil {
		logger.Fatalf("failed to start radius server: %v", err)
	}

	// RADIUS 全局配置接口（manage server）运行时控制 radiusSrv
	if frpcServer != nil {
		frpcServer.SetRadiusController(radiusSrv)
	}

	// 7. 等待退出信号
	_ = db // keep db reference
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	sig := <-sigCh
	logger.Infof("received signal %v, shutting down...", sig)
	if err := radiusSrv.Stop(); err != nil {
		logger.Warnf("radius server stop error: %v", err)
	}
	logger.Info("=== frps_helper stopped ===")
}

// deviceAuthenticator RADIUS 扩展的设备凭证/密钥查询依赖（main.go 装配）
type deviceAuthenticator struct {
	db *gorm.DB
}

// GetDeviceByUserName 按 user_name 查询设备（RADIUS 设备级认证）
func (d *deviceAuthenticator) GetDeviceByUserName(userName string) (*models.Device, bool, error) {
	if userName == "" {
		return nil, false, nil
	}
	var dev models.Device
	err := d.db.Where("user_name = ? AND deleted_at IS NULL", userName).First(&dev).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return &dev, true, nil
}

// GetRadiusSecretsByDeviceID 按 device_id 查询每设备 RADIUS 共享密钥
// （NAS-Identifier = device_id，报文验签用；未生成时 found=false 回退全局密钥）
func (d *deviceAuthenticator) GetRadiusSecretsByDeviceID(deviceID string) (string, string, bool, error) {
	if deviceID == "" {
		return "", "", false, nil
	}
	var dev models.Device
	err := d.db.Select("rad_auth_secret", "rad_acct_secret").
		Where("device_id = ? AND deleted_at IS NULL", deviceID).First(&dev).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	return dev.RadAuthSecret, dev.RadAcctSecret, true, nil
}

// ListRadiusSecrets 返回所有设备的认证/记账共享密钥
// （NAS 未携带 NAS-Identifier 时，用于确定其实际使用的密钥：
// 解出 PAP 密码并给响应正确签名）。
func (d *deviceAuthenticator) ListRadiusSecrets() ([]string, error) {
	var authSecrets []string
	if err := d.db.Model(&models.Device{}).
		Where("deleted_at IS NULL AND rad_auth_secret <> ''").
		Pluck("rad_auth_secret", &authSecrets).Error; err != nil {
		return nil, err
	}
	var acctSecrets []string
	if err := d.db.Model(&models.Device{}).
		Where("deleted_at IS NULL AND rad_acct_secret <> ''").
		Pluck("rad_acct_secret", &acctSecrets).Error; err != nil {
		return nil, err
	}
	return append(authSecrets, acctSecrets...), nil
}
