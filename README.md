# frps_helper

**简体中文** / [English](README.en.md)

MonkFish 云平台的设备接入与集中管理服务（Go，Apache-2.0）。一个进程提供三组**物理隔离**的 HTTP 服务（设备对接、FRPS 认证、北向管理），并可选内置 RADIUS 认证/记账服务；为 OpenWrt 设备（[`xfrpc_loader`](https://github.com/monkfish-iot/xfrpc_loader)）提供 join/会话、凭证托管、配置与证书管理。

> **文档网站**：[http://monkfish.cn](http://monkfish.cn) ｜ [frps_helper 服务端文档](http://monkfish.cn/server/index.html) ｜ [快速开始](http://monkfish.cn/quickstart/index.html)
>
> **配套组件**：[`xfrpc_loader`](https://github.com/monkfish-iot/xfrpc_loader)（设备端 C 守护进程）、[`openwrt-xfrpc_loader`](https://github.com/monkfish-iot/openwrt-xfrpc_loader)（OpenWrt 软件包）、[`MonkFish-UI`](../MonkFish-UI/README.md)（可视化管理面板）

| 项目 | 说明 |
|------|------|
| 语言 | Go 1.21+（模块声明 `go 1.26.1`，请使用较新工具链） |
| 许可证 | Apache-2.0 |
| 存储 | SQLite（默认）/ PostgreSQL |
| 依赖设备端 | `xfrpc_loader`（需 xfrpc 5.x 及以上） |

## 特性

- **三组物理隔离服务** — 设备面 6999、认证回调面 8089（仅 frps 可达）、管理面 7443 各自独立绑定与白名单，互不越权。
- **加入与会话管理** — 设备 `join` 获取 `session_id`，状态上报自动续期；空闲会话过期（默认 180s），单设备单会话。
- **frpc_mode 双模式** — `on` / `off` / `auto`；`auto` 比较报文 `local_if` IP 与客户端套接字 IP，一致走直连、不一致建隧道。
- **自动 / 白名单注册** — `auto_register` 运行时可切换；关闭时未授权设备 join 被拒并落库为 `pending`。
- **FRPS 第三方认证** — 实现 frps `httpPlugins`（`Login` / `Ping`），校验设备会话并把 `run_id` 替换为 `session_id`。
- **北向管理接口** — 设备分页查询与条件过滤、手动注册/批准、配置快照/配置项/策略、运行状态聚合。
- **凭证集中托管** — 设备密码经 CA 公钥加密（RSA-OAEP-SHA256）入库；明文查询默认关闭，可配 Bearer 令牌。
- **双向认证（方案 D 公钥钉扎）** — join/status/auth 请求验签、响应签名，公钥首次钉扎防抢注；服务器证书缺失时 **fail-closed** 拒绝启动。
- **RADIUS 认证/记账** — `device` / `local` / `radius` / `ldap` / `http` 五种认证源，认证源切换热生效，记账会话本地归档。
- **证书三槽位管理** — `ca` / `server-auth` / `https`，支持内容校验、两阶段热生效、版本历史、备份与回滚。
- **可靠存储与审计** — SQLite 零依赖开箱即用，可切 PostgreSQL；结构化日志完整记录 join 拒绝原因与认证失败。

## 服务与端口

| 组 | 协议 | 默认端口 | 默认绑定 | 用途 | 白名单 |
|----|------|----------|----------|------|--------|
| FRPS 认证 | HTTP | 8089 | `127.0.0.1` | frps `httpPlugins`（Login/Ping）、客户端列表、健康检查 | `frpc.auth_whitelist` |
| 设备对接 | HTTPS | 6999 | `0.0.0.0` | 设备 join / 状态上报 / 登录认证 / 健康检查 | 无（设备侧证书校验） |
| 北向管理 | HTTPS | 7443 | `127.0.0.1` | 设备查询/批准、配置、认证源、证书、本地用户、运行状态 | `frpc.manage_whitelist` |
| RADIUS 认证 | UDP | 8812 | `radius.auth_listen_addr` | Access-Request 处理 | 共享密钥 |
| RADIUS 记账 | UDP | 8813 | `radius.acct_listen_addr` | Start/Interim/Stop 记录与会话归档 | 共享密钥 |

- 6999/7443 共用运行时 TLS 证书：`device_tls: true` 时启用；证书缺失时管理口回退 HTTP 并告警。
- 6999 的证书必须由 **Monkfish Root CA** 签发（固件信任锚写死 `/etc/skey/ca.pem`，只验证书链不验主机名）。
- RADIUS 两服务由 `radius.auth_enable` / `radius.acct_enable` 独立开关，端口为 0 或缺省时取 8812/8813。

## 快速开始

要求 Go 1.21+（模块声明 `go 1.26.1`）。

```bash
cd frps_helper
go build -o frps_helper .

# 默认读取 ./configs/config.yaml，运行目录为当前目录
./frps_helper

# 指定运行目录（configs/ ca/ data/ certs/ logs/ 均相对该目录）与配置文件
./frps_helper -d /opt/monkfish/frps_helper -config configs/config.yaml
```

启动日志示例：

```
[FRPC] auth server starting on 127.0.0.1:8089 (HTTP)
[FRPC] device server starting on :6999 (HTTPS)
[FRPC] manage server starting on 127.0.0.1:7443 (HTTPS)
```

交叉编译（发布包）：

```bash
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o frps_helper .
```

## 配置

配置文件：[configs/config.yaml](configs/config.yaml)；字段全量示例见 [configs/config.example.yaml](configs/config.example.yaml)，结构定义见 [config/config.go](config/config.go)。

| 段 | 常用键 | 说明 |
|----|--------|------|
| `database` | `type` / `file` / `host` / `port` / `username` / `password` / `database` | SQLite（默认）或 PostgreSQL |
| `frpc` | `enable` / `auto_register` | 三组 HTTP 服务总开关、自动注册开关 |
| `frpc` | `port` / `auth_bind` / `auth_whitelist` | FRPS 认证端口（8089）与访问白名单 |
| `frpc` | `device_port` / `manage_port` / `manage_bind` / `manage_whitelist` | 设备面与管理面端口、绑定与白名单 |
| `frpc` | `frps_port` / `frps_admin_addr` / `frps_admin` / `frps_password` | 运行状态聚合使用的 FRPS dashboard 信息 |
| `frpc` | `xfrpc_server_addr` / `xfrpc_server_port` | 下发给设备的 frps 地址与端口 |
| `frpc` | `status_interval` / `session_ttl` / `offline_timeout` | 状态上报周期、会话与心跳超时 |
| `frpc` | `device_tls` / `device_cert_file` / `device_key_file` | 6999/7443 运行时 TLS 证书 |
| `frpc` | `mutual_auth` / `mutual_auth_window` / `server_cert_file` / `server_key_file` | 双向认证与时间戳容差 |
| `frpc` | `credential_query` / `credential_token` | 明文凭证查询开关与 Bearer 令牌 |
| `radius` | `auth_enable` / `acct_enable` / `auth_source` | RADIUS 开关与认证源 |
| `radius` | `auth_secret` / `acct_secret` | 全局共享密钥（`acct_secret` 空时回退 `auth_secret`） |
| `radius` | `upstream_*` / `ldap_*` / `http_*` | 上游 RADIUS、LDAP、HTTP 认证源参数 |
| `log` | `level` / `output` / `file_path` / `max_size` / `max_backups` / `max_age` | 日志级别、输出与轮转 |

> **RADIUS 配置分层**：`config.yaml` 的 `radius` 段仅为首次启动种子，持久化在数据库 `radius_configs` 单行表；此后 `GET/PUT /api/v1/config/radius` 只读写数据库。删除该行并重启可重新以文件值种子。

> **设备在线上报（可选，默认关闭）**：独立配置文件 `configs/report.yaml`（示例 [`configs/report.example.yaml`](configs/report.example.yaml)），文件不存在即关闭；可用 `-report-config` 指定路径。事件仅 `update`（设备心跳，按 `report_interval` 节流）与 `stop`（心跳超时）。

## 接入 FRPS

frps 通过 `httpPlugins` 调用本服务的认证接口（详见 [frpc认证接口规范](../Documents/接口规范/frpc认证接口规范.md)）：

```toml
[[httpPlugins]]
name = "monkfish-auth"
addr = "127.0.0.1:8089"
path = "/handler"
ops = ["Login", "Ping"]
```

frps 侧还需配置 `vhostHTTPPort = 20001`、`vhostHTTPSPort = 20000`、`subdomainHost = "frpclient.local"`，并配合服务器 dnsmasq 将 `*.frpclient.local` 泛解析到本机，设备会话域名方可访问。

## CA 与证书生成

服务端涉及两类密钥材料，用途不同，**互不可替代**：

| 用途 | 文件 | 说明 |
|------|------|------|
| CA 密钥对（凭证加密/签名） | `ca/ca_key.pem`、`ca/ca_cert.pem` | RSA 2048；设备密码 RSA-OAEP-SHA256 加密、响应 SHA256+PKCS1v15 签名 |
| 设备面 TLS（6999/7443） | `ca/server.cert.pem`、`ca/server.key.pem` | 必须由 **Monkfish Root CA** 签发；设备固件信任锚写死 `/etc/skey/ca.pem` |

### 1. 生成 CA 密钥对（脚本）

```bash
cd frps_helper
./scripts/gen-ca-cert.sh                    # 默认有效期 3650 天
DAYS=3650 CN=FRPS_HELPER_CA ./scripts/gen-ca-cert.sh
```

产出 `ca/ca_key.pem`（RSA 2048，PKCS#8）与 `ca/ca_cert.pem`（自签，默认 10 年），并自动设置 `600`/`644` 权限。

手动等价命令：

```bash
mkdir -p ca
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out ca/ca_key.pem
chmod 600 ca/ca_key.pem
openssl req -new -x509 -key ca/ca_key.pem -out ca/ca_cert.pem \
  -days 3650 -subj "/CN=FRPS_HELPER_CA" -sha256
chmod 644 ca/ca_cert.pem
```

检查与校验：

```bash
openssl x509 -in ca/ca_cert.pem -noout -subject -issuer -dates
openssl rsa  -in ca/ca_key.pem  -check -noout
```

设备侧持有 CA 公钥（`ca_cert.pem`）：以 RSA-OAEP(SHA256) 加密密码、以 SHA256+PKCS1v15 验证响应签名。更多细节见 [证书与会话密钥](../Documents/frps_helper/证书与会话密钥.md) 与 [ca/readme.txt](ca/readme.txt)。

### 2. 设备面 TLS 证书

- 生产环境**必须**使用 Monkfish Root CA 签发的 `ca/server.cert.pem` + `ca/server.key.pem`，直接从原可用服务器复制；**不可重新自签**，否则全部设备将因证书链校验失败而拒绝连接。
- `mutual_auth: true` 时服务器证书/私钥缺失即拒绝启动（fail-closed），部署前请先确认文件存在。
- 升级/同步时**严禁删除或重建 `ca/`、`certs/`、`data/`、`logs/`**，例如：`rsync -av --delete --exclude 'certs/' --exclude 'ca/' --exclude 'data/' --exclude 'logs/' frps_helper/ server:/opt/monkfish/frps_helper/`。
- 仅本地联调时，可用 `./scripts/gen-device-cert.sh <host>` 生成 `certs/device-server.{crt,key}`（ECDSA P-256，含 SAN），但真实设备不会信任该自签证书。

### 3. 在线证书管理

管理口提供证书三槽位（`ca` / `server-auth` / `https`）接口，支持直传校验、两阶段热生效、历史版本回滚与备份恢复，无需重启进程。详见 [证书管理接口设计方案](../Documents/设计文档/证书管理接口设计方案.md)。

## 接口概览

所有 HTTP 接口统一响应信封（[api/response.go](api/response.go)）：

```json
{ "error_code": 0, "msg": "ok", "body": { } }
```

| error_code | 含义 |
|------------|------|
| `0` | 成功 |
| `-1001` | 设备未授权 |
| `-1002` | 设备已禁用 |
| `-1003` | 会话不存在/已过期 |
| `-1004` | 请求参数错误 |
| `-1005` | 槽位或历史版本不存在 |
| `-1006` | 证书校验失败 |
| `-1007` | 版本冲突 / CA 轮换会孤立凭证 / 必选槽位不可删 |
| `-1008` | 证书内容超过大小限制 |
| `-2001` | 服务器内部错误 |

- **设备面（6999）**：`POST /api/v1/join`、`POST /api/v1/auth`、`GET /api/v1/health`、`POST|GET /api/v1/status/{sid}`。
- **FRPS 认证（8089）**：`POST /handler`（`ops` = `Login` / `Ping`）、`GET /clients`、`GET /health`。
- **管理面（7443）**：`/api/v1/devices`（查询/注册/预登记/删除）、`/api/v1/config/{auto_register|radius|snapshots|items|policy}`、`/api/v1/devices/radius[...]`、`/api/v1/radius/sessions`、`/api/v1/local-users[...]`、`/api/v1/system/status`、`/api/v1/certificates[...]`。

完整报文、分页与错误码见 [南向接口规范](../Documents/接口规范/南向接口规范.md)、[北向接口规范](../Documents/接口规范/北向接口规范.md)。

## 目录结构

```
frps_helper/
├── main.go            # 入口：配置加载、DB 初始化、RADIUS 种子、服务组装
├── api/               # 统一响应信封
├── config/            # 配置结构与回退逻辑
├── configs/           # config.yaml / config.example.yaml / report.example.yaml
├── database/          # SQLite / PostgreSQL 初始化
├── frpc/              # 三组 HTTP 服务、会话、证书、配置与状态接口
├── internal/report/   # 设备在线上报（可选，默认关闭）
├── models/            # GORM 模型
├── radius/            # RADIUS 认证/记账、认证源（device/local/radius/ldap/http）
├── pkg/               # ca / certmgr / logger / util
├── scripts/           # CA 与设备证书生成脚本
├── ca/ certs/ data/ logs/  # 运行时目录（证书、数据库、日志）
└── frps-config/       # frps.toml 模板
```

## 文档

| 文档 | 内容 |
|------|------|
| [frps_helper 服务端文档](http://monkfish.cn/server/index.html) | 在线概述、服务与核心特性 |
| [南向接口规范](../Documents/接口规范/南向接口规范.md) | join / status / auth / health 报文与错误码 |
| [frpc 认证接口规范](../Documents/接口规范/frpc认证接口规范.md) | FRPS 第三方认证（/handler、/clients、/health） |
| [北向接口规范](../Documents/接口规范/北向接口规范.md) | 管理接口、分页与过滤 |
| [客户端适配规范](../Documents/接口规范/客户端适配规范.md) | `xfrpc_loader` 客户端契约 |
| [接口测试指南](../Documents/接口规范/接口测试指南.md) | 按场景组合的 curl 示例 |
| [相关系统的安装说明](../Documents/接口规范/相关系统的安装说明.md) | 整套系统的安装与运行说明 |
| [证书与会话密钥](../Documents/frps_helper/证书与会话密钥.md) | CA、设备证书与密码加密 |
| [证书管理接口设计方案](../Documents/设计文档/证书管理接口设计方案.md) | 三槽位、热生效、版本与备份 |
| [配置文件管理设计方案](../Documents/设计文档/配置文件管理设计方案.md) | 快照、配置项与策略 |
| [HTTP 认证源服务器端开发手册](../Documents/设计文档/HTTP认证源服务器端开发手册.md) | `auth_source=http` 协议 |
| [部署手册](../Documents/运维/部署手册.md) | 生产部署与升级 |
| [CHANGELOG](../Documents/frps_helper/CHANGELOG.md) | 版本变更记录 |

## 部署

安装包由 [installer](../installer) 构建，部署到 `/opt/monkfish/frps_helper`，systemd unit 为 `frps_helper.service`（`User=monkfish`，`ExecStart=/opt/monkfish/frps_helper/frps_helper -d /opt/monkfish/frps_helper`）。升级时保留 `configs/`、`ca/`、`data/`、`logs/`。

## 许可

Apache License 2.0，详见仓库根目录 [LICENSE](LICENSE) / [NOTICE](NOTICE)。
