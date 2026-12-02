# CloudDesk

![CI](https://github.com/zhengxinzhengju/clouddesk/actions/workflows/ci.yml/badge.svg)

云桌面/云电脑产品的协议客户端与服务端实现（方案 A）。Go 1.26，**零第三方依赖**。

## 功能

- **管理平面（`mgmt`）**：实例六态状态机（OFF→BOOTING→READY→IN_USE→SHUTTING_DOWN→OFF/BOOT_FAILED）、幂等电源控制（requestId 去重，重启后恢复）、REST API、审计日志（JSONL + 轮转）、持久化（append-only + 快照压缩 + 损坏行容错）
- **信令平面（`session`）**：手写 RFC6455 WebSocket、WSS 信令、心跳清扫（含未注册连接回收与预认证并发上限）、会话协调（参与者校验）、Coturn HMAC 临时凭据
- **传输平面（`transfer`）**：分块传输（CRC32 逐块校验 + SHA256 终验）、断点续传、路径安全白名单（穿越/NTFS ADS/保留名/控制字节）
- **协议（`proto`）**：16 类消息、二进制线格式、版本协商
- **引擎防腐层（`engine`）**：minirtc 适配接口 + StubEngine（弱网注入），媒体面契约强校验
- **Web 控制台（`web`）**：原生 JS，六态徽标、防连点、信令日志、审计时间线、令牌鉴权适配
- **原生端骨架（`native`）**：C++ 桌面客户端与 Agent（CMake，待接入 minirtc 后编译）

## 安全模型

- API 鉴权：`Authorization: Bearer` 或 `X-API-Key`，恒定时间比较；`AdminToken` 仅审计、绝不兼职管理接口
- CORS：白名单精确回显 + 无条件 `Vary: Origin`
- WS 注册：token 校验，拒绝发生在进入注册表与凭据签发之前
- 持久化降级：store 故障时 `/readyz` 503、写类操作拒绝（写不进去就不报成功）

## 快速开始

```bash
go build ./...
go test ./... -count=1

# 一条命令看全链路时间线（开机幂等→就绪→会话→文件传输→关机→审计）
go run ./cmd/demo

# 管理服务器（Web 控制台）
go run ./cmd/mgmt-server -addr 127.0.0.1:8080 -static-dir web -seed 3 -data-dir ./data

# 会话服务器（TURN 凭据需要 secret）
CLOUDDESK_TURN_SECRET=<secret> go run ./cmd/session-server -addr 127.0.0.1:8443
```

生产环境请配置 `-api-token` / `-admin-token`（或环境变量 `CLOUDDESK_API_TOKEN` / `CLOUDDESK_ADMIN_TOKEN`）；未配置时以 dev 模式运行并打印醒目警告。

## K8s 探针

`/livez`（liveness，恒 200）· `/readyz`（readiness，含 store 健康）· `/healthz`（已弃用的兼容别名）

## 文档

- 架构、契约与时序：[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)

## CI

GitHub Actions（`.github/workflows/ci.yml`）：`linux-race`（`go test -race`）+ `cross-test`（ubuntu / windows / macos 矩阵）。

## 已知边界

`native/` 未编译（无 C++ 工具链）· `engine` 为 stub（待接入 minirtc）· WS 不支持分片且单帧 ≤8MiB · 审计无查询引擎/归档 · 超大请求体返回 400 而非 413
