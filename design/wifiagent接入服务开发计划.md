# wifiagent 接入服务开发计划（frps_helper 服务端）

> 目标：在现有 `frps_helper`（Go）中新增 wifiagent 设备接入面，接收 KPI/事件批次、配置下发、gap 与 on-demand 命令，并与现有设备注册、证书、鉴权、存储和指标复用。
> 设备端契约来源：`wifiagent/design/开发计划与阶段验收.md` §5、`wifiagent/src/up.c`；本文只规划服务端，不改设备端。

## 1. 范围

**本期做**

- 南向：批次上报（kpi/low/event）、签名鉴权、幂等落库、ack、seq 连续性检测。
- 配置：配置版本发布/查询（ETag），供设备 5min 轮询。
- 管理面：设备接入状态、批次/事件查询、gap 列表、配置版本、命令下发。
- 可观测：Prometheus 指标、结构化日志、保留期清理。

**本期不做**

- 设备端命令轮询/配置拉取（设备 M5 后再加，服务端先出 API）。
- 大数据明细库（ClickHouse）与跨租户分析；先用现有 SQLite/PostgreSQL。
- P3 写动作执行（设备端 gate 始终拒绝，服务端仅记录）。

## 2. 现状与复用

| 能力 | 现有实现 | 复用方式 |
|---|---|---|
| 进程/服务 | `frps_helper/main.go`，三组隔离 HTTP 服务 | 设备面 6999 上挂 `/api/wifiagent/v1/*` |
| 设备注册/会话 | `frpc/server.go` + `models/device.go`（`device_id` 唯一、`PubKey`） | 复用 `devices` 行与公钥做验签 |
| 响应信封 | `api/response.go`（`error_code/msg/body`） | 新接口沿用 |
| 存储 | GORM，SQLite/PostgreSQL，`database/database.go` | 新增模型与自动迁移 |
| 指标 | `pkg/metrics` | 新增 `wa_*` 指标 |
| 日志 | `pkg/logger` | 统一脱敏字段 |
| 证书 | `ca/`、`server.cert.pem`，设备信任锚 `/etc/skey/ca.pem` | 6999 现有 TLS 直接复用 |

## 3. 总体设计

```
device(wifiagent) --HTTPS/6999--> [wa auth middleware] --> [ingest handler]
                                                        --> [service: idempotency/seq/ack]
                                                        --> [store: GORM]
admin(MonkFish-UI) --HTTPS/7443--> [wa manage handler] --> [config/command/gap/query]
```

- 新包：`wifiagent/`（与 `radius/`、`frpc/` 平级）
  - `handler.go`：南向路由与请求解析/限长
  - `auth.go`：`wifiagent-auth-v1` 验签、时间窗、nonce 防重放
  - `service.go`：幂等、seq 状态、ack、gap 记录、限流
  - `store.go`：GORM 读写（批次/事件/状态/配置/命令/gap）
  - `manage.go`：北向查询与配置/命令管理
- 模型：`models/wifiagent.go`（新增 6 张表）
- 路由注册：`frpc/server.go` 的 `startDeviceServer` 增加 `wa.Register(mux, deps)`；管理面在 `startManageServer` 注册 `/api/v1/wifiagent/*`。
- 配置：`config/config.go` 增加 `wifiagent:` 段；`configs/config.example.yaml` 补样例。

## 4. 南向接口契约（设备面 6999）

### 4.1 鉴权头

```
Authorization: wifiagent-auth-v1 device_id=<id>,ts=<unix_s>,nonce=<44B base64>,sig=<base64>
```

服务端校验：

1. `ts` 与服务器时间差 ≤ `wifiagent.ts_window_s`（默认 300s）。
2. `nonce` 在 TTL 内未使用（内存 LRU + 可选 `wa_nonce` 表持久化）。
3. canonical 逐行拼接后，用设备公钥验 RSA PKCS#1 v1.5 + SHA-256：

```
wifiagent-auth-v1
<device_id>
<ts>
<nonce>
<sha256(body) hex>
```

4. 公钥来源：优先 `devices.pub_key`；缺失则查 `wa_device_keys`（待与 skey 对齐后定）。

失败返回 `401`，`error_code=-1001`；不记录 Authorization/nonce/签名。

### 4.2 批次上报

`POST /api/wifiagent/v1/batches`

- Header：`Content-Type: application/json`、`X-Batch-Id: <boot>-<from>-<to>-<sha1>`
- Body 两类（设备现状）：
  - KPI/low：`{schema_version,device_id,boot_id,batch_type:"kpi|low",seq_from,seq_to,ts_device,ts_quality,payload:[...]}`
  - 事件：`{schema_version,device_id,boot_id,type:"event",seq,ts_device,critical,key,payload:{...}}`
- 限制：`Content-Length ≤ 32768`；超出 `413`，`error_code=-1004`。
- 成功：`200 {error_code:0,body:{ack_seq:<seq_to>,server_ts:<ms>,duplicate:false}}`
- 幂等：`batch_id` 唯一；重复且摘要一致 → `200` + `duplicate:true` + 相同 `ack_seq`；摘要不一致 → `409`。
- ack 只在事务提交后返回；设备按 2xx 释放到 `seq_to`。

### 4.3 配置查询

`GET /api/wifiagent/v1/config?device_id=<id>&current=<sha256>`

- 鉴权：与批次相同的 `wifiagent-auth-v1` 头（body 为空，摘要为 `sha256("")`）。
- 200：`{error_code:0,body:{version:<sha256>,content:{...gencfg...}}}`
- 304：版本未变（设备继续用本地文件）
- 404：无可用配置（设备使用内置默认 + `config_error`）
- 设备行为：默认把 `push_endpoint` 的 `/batches` 替换为 `/config`；可用 `cloud.config_endpoint` 覆盖；5min 轮询，内容写 `/tmp` 后原子替换，失败保留旧配置。

### 4.4 gap 补拉

`POST /api/wifiagent/v1/gap`

- 请求：`{device_id,boot_id,from_seq,to_seq}`
- 响应：`202 {error_code:0,body:{mode:"resync"}}`（设备无历史缓存，服务端记录 gap 并提示全量重同步）
- 服务端落 `wa_gaps` 并计数；后续设备端增加最近 512 事件缓存后可返回 `events[]`。

### 4.5 命令/on-demand（设备端通道待建）

- `GET /api/wifiagent/v1/commands?device_id=...`：返回待执行命令（scan/probe/action），≤8 条。
- `POST /api/wifiagent/v1/commands/{id}/result`：回执。
- 限流：scan ≥900s、probe ≥60s；P1 写动作一律拒绝并审计。

## 5. 数据模型

| 表 | 关键列 | 索引/约束 |
|---|---|---|
| `wa_device_state` | `device_id` PK、`tenant_org_id`、`boot_id`、`last_seq`、`last_batch_id`、`last_seen` | `(device_id)` |
| `wa_batches` | `id`、`batch_id`、`device_id`、`boot_id`、`batch_type`、`seq_from/to`、`digest`、`payload`、`size`、`received_at` | `batch_id` unique；`(device_id,boot_id,seq_to)` |
| `wa_events` | `id`、`device_id`、`boot_id`、`seq`、`key`、`critical`、`payload`、`ts_device` | `(device_id,boot_id,seq)` unique |
| `wa_configs` | `id`、`tenant_org_id`、`device_id`(可空)、`version`、`content`、`active`、`published_at/by` | `(tenant_org_id,version)` |
| `wa_commands` | `id`、`device_id`、`kind`、`params`、`state`、`expires_at` | `(device_id,state)` |
| `wa_gaps` | `id`、`device_id`、`boot_id`、`from_seq`、`to_seq`、`detected_at`、`resolved_at` | `(device_id,boot_id)` |

保留策略（默认，可配）：批次 30 天、普通事件 30 天、critical 事件 90 天、命令 7 天、gap 90 天；每小时清理任务。

## 6. 关键机制

- **幂等**：`batch_id` 唯一索引 + 服务端重算 `sha256(payload)`；事务内写批次、事件、状态、ack。
- **顺序**：按 `(device_id,boot_id)` 维护 `last_seq`；`seq_from > last_seq+1` 写 gap；`seq_to <= last_seq` 视为重复/乱序，返回当前 ack。
- **ack**：提交后返回 `ack_seq=seq_to`；设备忽略响应体，但保留字段供后续使用。
- **重放防护**：ts 窗口 + nonce TTL；nonce 表定期清理。
- **限流**：按设备令牌桶（默认 1 batch/s，突发 5），全局 QPS 可配。
- **多租户**：`tenant_org_id` 来自设备注册；管理面按租户过滤。

## 7. 配置扩展（config.yaml）

```yaml
wifiagent:
  enable: true
  path_prefix: /api/wifiagent/v1
  max_body_bytes: 32768
  ts_window_s: 300
  nonce_ttl_s: 300
  retention_days: 30
  rate_limit_qps: 50
```

## 8. 管理面接口（7443）

| 方法/路径 | 用途 |
|---|---|
| `GET /api/v1/wifiagent/devices` | 接入状态、boot_id、last_seq、last_seen |
| `GET /api/v1/wifiagent/batches` | 按设备/类型/时间分页 |
| `GET /api/v1/wifiagent/events` | critical/关键词/时间过滤 |
| `GET /api/v1/wifiagent/gaps` | 未补拉缺口 |
| `GET/PUT /api/v1/wifiagent/config` | 配置版本发布、回滚 |
| `POST /api/v1/wifiagent/commands` | 下发 scan/probe/action（P3 拒绝） |

## 9. 可观测性

- 指标：`wa_ingest_total{type,result}`、`wa_duplicate_total`、`wa_auth_fail_total{reason}`、`wa_batch_bytes`、`wa_seq_gap_total`、`wa_ingest_latency_seconds`、`wa_device_last_seq`。
- 日志：仅记录 `device_id/batch_id/type/seq_from/seq_to/size/result`；禁止 body 全文与签名材料。
- 告警建议：鉴权失败率 >1%、连续 gap、单设备 10min 无上报、批次体积接近 32KB。

## 10. 阶段计划

### 10.1 实施进度（2026-12-01）

**S0 已完成**

- 路由：`wifiagent.Register()` 挂在 6999 设备面，路径 `/api/wifiagent/v1/batches`（`frpc/device_handler.go`）。
- 鉴权：`wifiagent/auth.go` 实现 `wifiagent-auth-v1` 解析、ts±300s、RSA PKCS#1 v1.5 + SHA-256、nonce 防重放；设备公钥取 `devices.pub_key`。
- 限长：32KB，超限 413；缺签名 401；非法 JSON/版本/设备不匹配 400。
- 验证：`go test ./wifiagent/...` 覆盖 200/401/重放/篡改/413。

**S1 已完成**

- 模型：`models/wifiagent.go` 新增 `wa_device_state / wa_batches / wa_events / wa_gaps`，已加入 `database.AutoMigrate`。
- 幂等：`batch_id` 唯一 + 服务端 `sha256(body)`；重复同摘要返回相同 `ack_seq` 且 `duplicate=true`，摘要不同返回 409。
- 顺序：按 `(device_id,boot_id)` 维护 `last_seq`；`seq_from > last_seq+1` 写 gap；boot 变化重置水位。
- 事务：批次、事件、状态、gap 单事务提交后返回 ack。
- 验证：`go build ./...`、`go vet ./wifiagent/...`、`go test ./wifiagent/...` 全通过（5 项）。

**S2 已完成**

- 管理面（7443）只读查询：`GET /api/v1/wifiagent/{devices,batches,events,gaps}`，支持分页、device_id/boot_id/batch_type/tenant/key/critical/时间区间过滤；批次默认不返回 payload（`include_payload=1` 开启）。
- 指标（`internal/metrics/wifiagent.go`）：`wifiagent_ingest_total{type,result}`、`auth_fail_total{reason}`、`batch_bytes`、`ingest_duration_seconds`、`seq_gap_total`；接入 6999 上报路径与 gap 写入点。
- 响应沿用 `api.NewResponse` 信封（error_code/msg/body）。
- 验证：`go build ./...`、`go test ./wifiagent/...` 共 6 项 PASS（含管理查询四项接口）。

**S3 已完成**

- 配置模型：`models.WAConfig`（`tenant_org_id + device_id + version` 唯一，`device_id=""` 为租户默认）。
- 设备面：`GET /api/wifiagent/v1/config`，签名鉴权；支持 `current=<version>` 与 `If-None-Match`，命中返回 304，否则 200 `{version,content}` 并带 `ETag`；优先设备级配置，回退租户级。
- 管理面：`PUT /api/v1/wifiagent/config` 发布（内容 sha256 即版本，同作用域仅一个 active，重复内容幂等）；`GET /api/v1/wifiagent/config?tenant_org_id&device_id&version` 查询最新/指定版本。
- Gap：`POST /api/wifiagent/v1/gap` 记录并返回 `{mode:"resync"}`（同范围未解决缺口幂等）；`GET /api/v1/wifiagent/gaps?resolved=0|1` 支持解决状态过滤；`POST /api/v1/wifiagent/gaps/resolve` 标记解决。
- 验证：`go build ./...`、`go test ./wifiagent/...` 共 10 项 PASS（配置发布/幂等/优先级、ETag、gap 记录与解决）。

**S4 已完成（服务端）**

- 模型：`models.WACommand`（pending/sent/done/failed/expired/rejected，TTL、params、result、issued_by）。
- 设备面：`GET /api/wifiagent/v1/commands` 拉取 pending（≤8，拉取即置 sent）；`POST /api/wifiagent/v1/commands/{id}/result` 回执 done/failed，非法状态返回 409。
- 管理面：`POST /api/v1/wifiagent/commands` 下发仅允许 `scan/probe`；限流 scan≥900s、probe≥60s，队列上限 8，TTL 30–3600s；`action` 等写动作落 `rejected` 审计并返回 `-1007`；`GET` 支持 device_id/state/kind 过滤。
- 过期：拉取/列表前懒清理 pending/sent → expired。
- 指标：`wifiagent_command_total{kind,state}`。
- 验证：`go build ./...`、`go test ./wifiagent/...` 共 12 项 PASS（下发/限流/动作拒绝/设备拉取/回执/过期）。

说明：设备端命令轮询与执行已接入（`wifiagent/src/cmd.c`：10s 轮询 `GET /commands`，scan 走 iwinfo 异步子进程、probe 复用 F6/F7/F12，回执 `POST /commands/{id}/result`，本地限流与 kind 白名单）；尚待目标 SDK 编译与真机联调复验。

说明：`batch_id` 按设备实现含 `boot_id` 连字符，服务端不拆分校验，作为不透明唯一键；内容一致性由摘要保证。配置段（`wifiagent:`）暂用包内常量，S5 前接入 YAML。

| 阶段 | 目标 | 交付 | 验收 |
|---|---|---|---|
| S0 契约骨架 | 路由/鉴权/信封/限长 | `wifiagent/handler.go`、`auth.go`、路由注册、fixtures | 合法请求 200；坏签名 401；超长 413；`go test` |
| S1 幂等落库 | 批次/事件/状态表与事务 | `models/wifiagent.go`、`store.go`、迁移 | 同 batch 重投仅 1 行且同 ack；并发重复安全；gap 记录 |
| S2 查询与管理 | 分页/过滤/租户隔离 | `manage.go`、管理路由、指标 | 分页正确；租户不可越权；指标可抓取 |
| S3 配置与 gap | 版本发布/ETag、gap 列表 | 配置表/接口、清理任务 | 200/304/404 正确；回滚生效；设备实际拉取成功；gap 可查 |
| S4 命令通道 | 队列/过期/限流 | `wa_commands`、命令 API | scan/probe 限流生效；P1 动作拒绝并审计 |
| S5 加固与联调 | TLS/重放/压测/真机 | 压测报告、部署说明 | 100 设备×1 批/min 稳定；M5 case04–09 通过 |

## 11. 测试策略

- 单元：签名 canonical、nonce 过期、批次解析、seq 判定、限流。
- 契约：直接复用设备端 `test_main.c` 的 envelope 样本与 `batch_id` 规则做 golden fixtures。
- 集成：临时 SQLite，覆盖迁移、事务回滚、重复插入。
- 端到端：一台设备指向 6999，验证 200/重投/断网重连；与 M5 脚本联动。
- 压测：vegeta/k6，目标 100 设备、1 batch/min、P95 <100ms（不含 TLS 握手）。

## 12. 风险与开放决策

| 项 | 影响 | 结论/建议 |
|---|---|---|
| 设备公钥来源 | 验签失败 | **已确认**：复用 `devices.pub_key`（与 skey 同一密钥） |
| `skey_sign` 算法 | 签名不兼容 | **已确认**：RSA-2048 PKCS#1 v1.5 + SHA-256，Base64（约束 §A-3） |
| 端点/端口 | 设备配置变更 | **已确认**：复用设备面 6999 + `/api/wifiagent/v1` 前缀 |
| 配置下发 | 设备只轮询本地文件 | **已解决**：设备侧 `wa_cfg_fetch()` 已实现签名 GET + 原子替换 |
| gap 补拉 | 设备无历史缓存 | S3 先 `resync`；设备后续加 512 条缓存再支持 events |
| 存储增长 | SQLite 体积/锁 | WAL + 保留期；高负载切 PostgreSQL |
| 时钟偏差 | ts 窗口拒绝 | 设备侧已有 NTP；窗口 300s 可配 |

## 13. 交付物与 DoD

- 代码：`wifiagent/` 包、`models/wifiagent.go`、路由/配置/迁移。
- 文档：本计划、南向接口补充章节（`Documents/接口规范/`）、配置样例。
- 测试：`go test ./...` 全绿、race 通过、集成/压测报告。
- 运维：指标面板、保留期任务、部署说明。
- 验收：S0–S5 表逐项打勾；与 wifiagent M5 用例联合通过。

## 14. 与设备端字段对齐清单

- Header：`Authorization: wifiagent-auth-v1 device_id=...,ts=...,nonce=...,sig=...`、`X-Batch-Id`。
- KPI/low：`batch_type`、`seq_from/seq_to`、`payload` 数组。
- 事件：`type:"event"`、`seq`、`critical`、`key`、`payload` 对象。
- 批次上限 32768B；kpi/low/event 不混批。
- `batch_id = boot_id-seq_from-seq_to-sha1(payload)`（设备实现带连字符，服务端按同规则校验）。
