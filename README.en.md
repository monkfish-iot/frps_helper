# frps_helper

[简体中文](README.md) / **English**

Cloud-side device onboarding and management service for the MonkFish platform (Go, Apache-2.0). A single process exposes three **physically isolated** HTTP services (device, FRPS auth, northbound management) plus optional RADIUS auth/accounting, and provides join/session handling, credential vaulting, configuration and certificate management for OpenWrt devices running [`xfrpc_loader`](https://github.com/monkfish-iot/xfrpc_loader).

> **Documentation site**: [http://monkfish.cn](http://monkfish.cn) ｜ [frps_helper server docs](http://monkfish.cn/server/index.html) ｜ [Quick start](http://monkfish.cn/quickstart/index.html)
>
> **Companion projects**: [`xfrpc_loader`](https://github.com/monkfish-iot/xfrpc_loader) (device daemon), [`openwrt-xfrpc_loader`](https://github.com/monkfish-iot/openwrt-xfrpc_loader) (OpenWrt package feed), [`MonkFish-UI`](../MonkFish-UI/README.md) (web console)

| Item | Details |
|------|---------|
| Language | Go 1.21+ (module declares `go 1.26.1`; use a recent toolchain) |
| License | Apache-2.0 |
| Storage | SQLite (default) / PostgreSQL |
| Device side | `xfrpc_loader` (requires xfrpc 5.x or later) |

## Features

- **Three isolated services** — device-facing 6999, auth callback 8089 (reachable by frps only) and management 7443 each have their own bind address and IP/CIDR whitelist.
- **Join and session management** — devices `join` to obtain a `session_id`; status reports renew it; idle sessions expire (default 180 s); one session per device.
- **frpc_mode dual mode** — `on` / `off` / `auto`; `auto` compares the reported `local_if` IP with the socket IP to choose direct access vs tunnel.
- **Auto / whitelist registration** — `auto_register` is runtime-adjustable; unauthorized joins are rejected and stored as `pending`.
- **FRPS third-party auth** — implements frps `httpPlugins` (`Login` / `Ping`), validates the device session and replaces `run_id` with `session_id`.
- **Northbound management API** — paginated device queries with filters, manual register/approve, config snapshots/items/policies, aggregated runtime status.
- **Credential vault** — device passwords are stored encrypted with the CA public key (RSA-OAEP-SHA256); plaintext query is off by default and can be guarded by a Bearer token.
- **Mutual authentication (plan D, public-key pinning)** — request/response signing for join/status/auth, pins the device key on first join; **fail-closed** startup when server cert/key are missing.
- **RADIUS auth/accounting** — `device` / `local` / `radius` / `ldap` / `http` authentication sources with hot switching; accounting sessions archived locally.
- **Three certificate slots** — `ca` / `server-auth` / `https` with validation, two-stage hot apply, version history, backups and rollback.
- **Solid storage and auditing** — zero-dependency SQLite out of the box, PostgreSQL optional; structured logs fully record join rejections and auth failures.

## Services and ports

| Group | Protocol | Default port | Default bind | Purpose | Whitelist |
|-------|----------|--------------|--------------|---------|-----------|
| FRPS auth | HTTP | 8089 | `127.0.0.1` | frps `httpPlugins` (Login/Ping), client list, health check | `frpc.auth_whitelist` |
| Device | HTTPS | 6999 | `0.0.0.0` | join / status / login auth / health check | none (device-side cert check) |
| Management | HTTPS | 7443 | `127.0.0.1` | device query/approve, config, auth sources, certificates, local users, status | `frpc.manage_whitelist` |
| RADIUS auth | UDP | 8812 | `radius.auth_listen_addr` | Access-Request handling | shared secret |
| RADIUS accounting | UDP | 8813 | `radius.acct_listen_addr` | Start/Interim/Stop sessions and archiving | shared secret |

- 6999/7443 share a runtime TLS certificate (`device_tls: true`); if the certificate is missing, the management port falls back to HTTP with a warning.
- The 6999 certificate **must** be issued by the **Monkfish Root CA** (firmware trust anchor `/etc/skey/ca.pem`, chain-only verification, no hostname check).
- RADIUS services are toggled independently by `radius.auth_enable` / `radius.acct_enable`; port 0 or omitted means 8812/8813.

## Getting started

Requires Go 1.21+ (module declares `go 1.26.1`).

```bash
cd frps_helper
go build -o frps_helper .

# Uses ./configs/config.yaml and the current directory as base dir
./frps_helper

# Explicit base dir (configs/ ca/ data/ certs/ logs/ are relative to it) and config file
./frps_helper -d /opt/monkfish/frps_helper -config configs/config.yaml
```

Expected startup log:

```
[FRPC] auth server starting on 127.0.0.1:8089 (HTTP)
[FRPC] device server starting on :6999 (HTTPS)
[FRPC] manage server starting on 127.0.0.1:7443 (HTTPS)
```

Cross-compile for release packages:

```bash
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o frps_helper .
```

## Configuration

See [configs/config.yaml](configs/config.yaml) and the fully commented [configs/config.example.yaml](configs/config.example.yaml); the struct is defined in [config/config.go](config/config.go).

| Section | Key options | Notes |
|---------|-------------|-------|
| `database` | `type` / `file` / `host` / `port` / `username` / `password` / `database` | SQLite (default) or PostgreSQL |
| `frpc` | `enable` / `auto_register` | Master switch for the three HTTP services; auto-registration |
| `frpc` | `port` / `auth_bind` / `auth_whitelist` | FRPS auth port (8089) and access whitelist |
| `frpc` | `device_port` / `manage_port` / `manage_bind` / `manage_whitelist` | Device and management ports, binds and whitelists |
| `frpc` | `frps_port` / `frps_admin_addr` / `frps_admin` / `frps_password` | FRPS dashboard used for status aggregation |
| `frpc` | `xfrpc_server_addr` / `xfrpc_server_port` | frps address/port handed to devices |
| `frpc` | `status_interval` / `session_ttl` / `offline_timeout` | Status interval, session and heartbeat timeouts |
| `frpc` | `device_tls` / `device_cert_file` / `device_key_file` | Runtime TLS certificate for 6999/7443 |
| `frpc` | `mutual_auth` / `mutual_auth_window` / `server_cert_file` / `server_key_file` | Mutual auth and timestamp window |
| `frpc` | `credential_query` / `credential_token` | Plaintext credential query switch and Bearer token |
| `radius` | `auth_enable` / `acct_enable` / `auth_source` | RADIUS switches and authentication source |
| `radius` | `auth_secret` / `acct_secret` | Global shared secrets (`acct_secret` falls back to `auth_secret`) |
| `radius` | `upstream_*` / `ldap_*` / `http_*` | Upstream RADIUS, LDAP and HTTP auth source settings |
| `log` | `level` / `output` / `file_path` / `max_size` / `max_backups` / `max_age` | Log level, output and rotation |

> **RADIUS config layering**: the `radius` section in `config.yaml` is only a seed for first startup; settings live in the single-row `radius_configs` table and are changed through `GET/PUT /api/v1/config/radius`. Delete that row and restart to re-seed from the file.

## FRPS integration

frps calls the auth service through `httpPlugins` (see [frpc auth spec](../Documents/接口规范/frpc认证接口规范.md)):

```toml
[[httpPlugins]]
name = "monkfish-auth"
addr = "127.0.0.1:8089"
path = "/handler"
ops = ["Login", "Ping"]
```

Also configure `vhostHTTPPort = 20001`, `vhostHTTPSPort = 20000` and `subdomainHost = "frpclient.local"` in frps, and add a dnsmasq wildcard for `*.frpclient.local` pointing at the frps host so device session domains resolve.

## CA and certificate generation

Two distinct key materials are involved; they are **not interchangeable**:

| Purpose | Files | Notes |
|---------|-------|-------|
| CA key pair (credential encryption/signing) | `ca/ca_key.pem`, `ca/ca_cert.pem` | RSA 2048; RSA-OAEP-SHA256 password decryption and SHA256+PKCS1v15 response signing |
| Device-facing TLS (6999/7443) | `ca/server.cert.pem`, `ca/server.key.pem` | Must be issued by the **Monkfish Root CA**; firmware trust anchor is `/etc/skey/ca.pem` |

### 1. Generate the CA key pair (script)

```bash
cd frps_helper
./scripts/gen-ca-cert.sh                    # 3650 days by default
DAYS=3650 CN=FRPS_HELPER_CA ./scripts/gen-ca-cert.sh
```

Outputs `ca/ca_key.pem` (RSA 2048, PKCS#8) and `ca/ca_cert.pem` (self-signed, 10 years), with `600`/`644` permissions applied.

Equivalent manual commands:

```bash
mkdir -p ca
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out ca/ca_key.pem
chmod 600 ca/ca_key.pem
openssl req -new -x509 -key ca/ca_key.pem -out ca/ca_cert.pem \
  -days 3650 -subj "/CN=FRPS_HELPER_CA" -sha256
chmod 644 ca/ca_cert.pem
```

Verify:

```bash
openssl x509 -in ca/ca_cert.pem -noout -subject -issuer -dates
openssl rsa  -in ca/ca_key.pem  -check -noout
```

Devices hold the CA public key (`ca_cert.pem`) to encrypt passwords with RSA-OAEP(SHA256) and verify response signatures with SHA256+PKCS1v15. See [证书与会话密钥](../Documents/frps_helper/证书与会话密钥.md) and [ca/readme.txt](ca/readme.txt) for details.

### 2. Device-facing TLS certificate

- In production, **always** use `ca/server.cert.pem` + `ca/server.key.pem` issued by the Monkfish Root CA, copied from a working deployment. **Do not regenerate self-signed certs**, or every device will reject the server on chain validation.
- With `mutual_auth: true`, the service refuses to start (fail-closed) when the server certificate or key is missing — verify the files before deploying.
- Never delete or recreate `ca/`, `certs/`, `data/` or `logs/` during upgrades/syncs, e.g. `rsync -av --delete --exclude 'certs/' --exclude 'ca/' --exclude 'data/' --exclude 'logs/' frps_helper/ server:/opt/monkfish/frps_helper/`.
- For local testing only, `./scripts/gen-device-cert.sh <host>` creates `certs/device-server.{crt,key}` (ECDSA P-256 with SANs); real devices will not trust this self-signed certificate.

### 3. Online certificate management

The management API exposes three slots (`ca` / `server-auth` / `https`) with upload validation, two-stage hot apply, version rollback and backup/restore, without restarting the process. See [certificate API design](../Documents/设计文档/证书管理接口设计方案.md).

## API summary

All HTTP APIs use a unified envelope ([api/response.go](api/response.go)):

```json
{ "error_code": 0, "msg": "ok", "body": { } }
```

| error_code | Meaning |
|------------|---------|
| `0` | Success |
| `-1001` | Device unauthorized |
| `-1002` | Device disabled |
| `-1003` | Session missing/expired |
| `-1004` | Invalid parameter |
| `-1005` | Slot or version not found |
| `-1006` | Certificate validation failed |
| `-1007` | Conflict / CA rotation would orphan credentials / required slot cannot be deleted |
| `-1008` | Certificate payload too large |
| `-2001` | Internal error |

- **Device (6999)**: `POST /api/v1/join`, `POST /api/v1/auth`, `GET /api/v1/health`, `POST|GET /api/v1/status/{sid}`.
- **FRPS auth (8089)**: `POST /handler` (`ops` = `Login` / `Ping`), `GET /clients`, `GET /health`.
- **Management (7443)**: `/api/v1/devices` (query/register/pre-register/delete), `/api/v1/config/{auto_register|radius|snapshots|items|policy}`, `/api/v1/devices/radius[...]`, `/api/v1/radius/sessions`, `/api/v1/local-users[...]`, `/api/v1/system/status`, `/api/v1/certificates[...]`.

Full payloads, pagination and error codes: [southbound spec](../Documents/接口规范/南向接口规范.md), [northbound spec](../Documents/接口规范/北向接口规范.md).

## Repository layout

```
frps_helper/
├── main.go            # entry: config, DB init, RADIUS seeding, service wiring
├── api/               # unified response envelope
├── config/            # config structs and fallbacks
├── configs/           # config.yaml / config.example.yaml
├── database/          # SQLite / PostgreSQL initialization
├── frpc/              # three HTTP services, sessions, certificates, config/status APIs
├── models/            # GORM models
├── radius/            # RADIUS auth/accounting and sources (device/local/radius/ldap/http)
├── pkg/               # ca / certmgr / logger / util
├── scripts/           # CA and device certificate scripts
├── ca/ certs/ data/ logs/  # runtime directories (certs, database, logs)
└── frps-config/       # frps.toml template
```

## Documentation

| Document | Contents |
|----------|----------|
| [frps_helper server docs](http://monkfish.cn/server/index.html) | Online overview, services and features |
| [Southbound API spec](../Documents/接口规范/南向接口规范.md) | join / status / auth / health payloads and error codes |
| [frpc auth spec](../Documents/接口规范/frpc认证接口规范.md) | FRPS third-party auth (/handler, /clients, /health) |
| [Northbound API spec](../Documents/接口规范/北向接口规范.md) | Management APIs, pagination and filters |
| [Client adaptation spec](../Documents/接口规范/客户端适配规范.md) | `xfrpc_loader` client contract |
| [API testing guide](../Documents/接口规范/接口测试指南.md) | Scenario-based curl examples |
| [System installation notes](../Documents/接口规范/相关系统的安装说明.md) | Install/run notes for the whole system |
| [Certificates and session keys](../Documents/frps_helper/证书与会话密钥.md) | CA, device certs and password encryption |
| [Certificate API design](../Documents/设计文档/证书管理接口设计方案.md) | Slots, hot apply, versions and backups |
| [Config management design](../Documents/设计文档/配置文件管理设计方案.md) | Snapshots, items and policies |
| [HTTP auth source server manual](../Documents/设计文档/HTTP认证源服务器端开发手册.md) | `auth_source=http` protocol |
| [Deployment manual](../Documents/运维/部署手册.md) | Production deployment and upgrades |
| [CHANGELOG](../Documents/frps_helper/CHANGELOG.md) | Release history |

## Deployment

Release packages are built by [installer](../installer) and installed to `/opt/monkfish/frps_helper`; the systemd unit is `frps_helper.service` (`User=monkfish`, `ExecStart=/opt/monkfish/frps_helper/frps_helper -d /opt/monkfish/frps_helper`). Upgrades keep `configs/`, `ca/`, `data/` and `logs/`.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
