# Fnet Rust 实现说明

Fnet 使用 Rust 实现（`rust/` Cargo workspace，二进制 `fnet-rs`），覆盖全部
**57 个复选框功能**、9 个 `protocols.*` 协议处理器与 7 个额外处理器（共 73 个
已注册 handler），以及 WebUI HTTP API、MCP stdio、PCAP-over-IP 与实时抓包。

> 历史说明：迁移阶段曾保留 Python 实现作为差分 oracle，并以
> `scripts/rust_parity.py` 做过 21/21 用例对齐；Python 实现与相关脚本现已全部移除，
> 仓库只保留 Rust 实现、WebUI 前端静态资源与抓包夹具。

## 构建与运行

需要 Rust stable（edition 2021）与 `tshark`（抓包功能必需；纯日志分析不需要）。

```bash
cd rust
cargo test --workspace        # 365 项单元/契约/快照测试
cargo build --release         # 产物：rust/target/release/fnet-rs
cd ..

# 建议用独立 FNET_HOME 隔离配置/缓存/日志；从仓库根目录运行以自动找到 rust/assets 与 rust/webui/static
FNET_HOME=/tmp/fnet-rs-dev ./rust/target/release/fnet-rs \
    -C tests/data/http_ntlm.pcap \
    --features checkBox_10,checkBox_30,checkBox_39 --json

# 日志输入（不需要 tshark）
FNET_HOME=/tmp/fnet-rs-dev ./rust/target/release/fnet-rs \
    -C access.log --features checkBox_61,checkBox_62,checkBox_63,checkBox_64 --json

# WebUI / MCP / PCAP-over-IP
FNET_HOME=/tmp/fnet-rs-dev ./rust/target/release/fnet-rs --no-browser
FNET_HOME=/tmp/fnet-rs-dev ./rust/target/release/fnet-rs --mcp
FNET_HOME=/tmp/fnet-rs-dev ./rust/target/release/fnet-rs --pcap-over-ip 18000
```

- 资源查找顺序：`FNET_ASSETS` → 可执行文件同级/向上查找 `assets` 或
  `rust/assets` → 当前目录的 `rust/assets` 或 `assets` → 编译时仓库路径。
  静态前端位于 `rust/webui/static`，与 `rust/assets` 同级（`webui/static`）。
- `--features` 接受复选框 id（如 `checkBox_10`）与处理器名（如
  `protocols.http2`、`protocols.detect`、`webshell.decrypt`）。`--json` 模式
  stdout 只输出 JSON，诊断信息写到 stderr。
- CLI 支持 `-C`、`--all`、`--features`、`--param`、`--rules`、`--shards`、
  `--resume`、`--compare`、`--json`、`--list-features`、`--list-tools`、
  `--doctor`、`--clean-cache`、`--version`、`--no-browser`、`--host`/`--port`、
  `--mcp`、`--pcap-over-ip`。
- 输出契约：stdout JSON 为 `{ok, job, findings, count, kinds, artifacts}`，
  任务目录 `<FNET_HOME>/cache/jobs/<id>/` 写出 `findings.json`、`report.txt`、
  `report.md`、`report.html` 与各功能产出。

## 工作区结构

- `fnet-core`：路径/配置/注册表/findings/报告/tshark 封装/pcap 原生解析/
  日志解析/任务调度/规则引擎/编解码/WebUI 服务层等公共基础设施。
- `fnet-features`：73 个已注册 handler（57 个复选框功能 + 9 个
  `protocols.*` + 7 个额外处理器）；加密与协议模块拆分为
  `crypto_w1e.rs`/`crypto_w1f.rs`、`codec_w1f.rs`、`protocols*.rs` 等。
- `fnet-web`：axum WebUI HTTP API（`X-Fnet-Token` / `?token=` 鉴权、
  `/api/health` 与静态资源公开、CSP nonce 注入）、MCP stdio（8 个工具）、
  PCAP-over-IP、实时抓包与任务控制。
- `fnet-cli`：`fnet-rs` 二进制，参数解析、无界面运行、WebUI 启动与退出码。
- `fnet-bench`：原生 pcap 读取/解码微基准。

## 功能覆盖

- **57 个复选框功能**：关键字检测、HTTP/Web/Webshell/Shiro、SQL 盲注、
  日志分析 5 项、C2/认证/协议流量、工控、USB/蓝牙/无线、TLS/QUIC/RDP、杂项等。
- **9 个 `protocols.*` 处理器**：`protocols.detect`、`protocols.credentials`、
  `protocols.websocket`、`protocols.http2`、`protocols.redis`、`protocols.postgres`、
  `protocols.mongodb`、`protocols.ldap`、`protocols.smb2`。
- **7 个额外处理器**：`flows.http_login`、`webshell.decrypt`、`text_scan.deep`、
  `forensics.correlate`、`forensics.timeline`、`tls.quic`、`ics.mms`。

性能路径：`checkBox_10` 默认走原生流式 pcap 扫描（无法原生还原的协议自动回退
tshark）、日志解析缓存、原生 TCP 流重组与协议解析、加解密与规则引擎。

## 性能基准

最近一次基准见 [`docs/RUST_PERFORMANCE.md`](RUST_PERFORMANCE.md)（Linux x86_64，
24 线程，tshark 5.0.1）：

| 输入 | 功能 | Rust 耗时 | Rust 峰值 RSS | findings |
| --- | --- | ---: | ---: | ---: |
| 10 MB 抓包 | `checkBox_10,checkBox_30` | 462 ms | 161.2 MB | 210 |
| 100 MB 抓包 | `checkBox_10,checkBox_30` | 1.56 s | 317.6 MB | 210 |
| 64 MB 日志 | `checkBox_61..64` | 1.70 s | 308.1 MB | 32 |

## WebUI API、MCP、PCAP-over-IP 与任务控制

- 元数据与配置：`GET /api/meta`、`GET/POST /api/config`、`/api/rules`；
- 任务与历史：`POST /api/analyze`、`POST /api/batch` 及 `pause`/`resume`/
  `reorder`/`concurrency`/`report`、`GET /api/jobs`、`GET /api/jobs/<id>`
  （增量日志与产出）、`cancel`/`pause`/`resume`、`GET /api/history`、
  `GET /api/history/<id>`、`POST /api/history/<id>/delete`；
- 上传与下载：`POST /api/upload`（流式 multipart 与原始 body、后缀校验、
  `X-Kind: keylog/key/rules`）、`GET /api/download`（单文件与 ZIP 打包）、
  `GET /api/findings`（JSON/CSV、过滤、标注合并）、`GET /api/report`、
  `GET /api/packet`（帧上下文与 pcapng 片段）、`GET /api/log`；
- 分析辅助：`GET /api/compare`、`GET /api/topology`、`GET/POST /api/annotations`、
  `GET /api/smb/hints`、`POST /api/smb/decrypt`、`GET/POST /api/crack`、
  `GET/POST /api/ntlmcrack` 及 cancel、`POST /api/replay`、`POST /api/decode`、
  `POST /api/payload/crack`；
- 菜单动作：`POST /api/action`（统计 `ports`/`http_uri`/`ip`/`hierarchy`/
  `timeline`/`topology`/`protocol`/`timeline_packets` 与日志统计 `timeline`/
  `hierarchy`/`ip`/`entities`/`topology`/`protocol`/`timeline_packets`、
  `export_objects`/`carve`/`repair`/`etl`/`http_login`、插件管理、打开路径、
  保存/重载配置、`update_check`）、`POST /api/shutdown`；
- 实时抓包：`GET /api/capture/interfaces`、`GET /api/capture/status`、
  `POST /api/capture/start`、`POST /api/capture/stop`（SIGINT 停止，服务关闭时
  自动收尾）；
- MCP stdio：`fnet-rs --mcp` 暴露 `list_features`、`analyze`、`get_findings`、
  `get_packet`、`compare_jobs`、`get_report`、`resume_job`、`list_jobs`；
- PCAP-over-IP：`fnet-rs --pcap-over-ip PORT` 校验 pcap/pcapng 流、落盘
  `<FNET_HOME>/cache/pcap-over-ip/` 并自动创建分析任务。

## 已知差异与限制

- **SMB3 解密**：`POST /api/smb/decrypt` 完成参数校验、线索自动填入与错误
  语义，但解密本身返回 `ok: false`（“SMB3 解密在 Rust 版本中尚未实现”）。
- **自定义规则**：规则文件解析/导入/查询与任务执行期间扫描已实现（YARA
  子集 `any`/`all`/`N of them`/简单表达式、逐行正则、JSON），支持抓包与日志
  输入并写入 `rule` findings；受 Rust `regex` 引擎限制，依赖前后向断言或
  反向引用的正则会跳过。
- **配置传播**：`POST /api/config` 更新 WebUI 持有的配置快照并持久化，
  新提交的 analyze/batch/capture 会把相关默认参数注入任务；已构造的
  `JobManager`/`ToolBox` 仍持有启动时的 `Arc<Config>`（tshark 缓存/路径等
  设置需重启生效）。
- **`/api/log`**：无 `job` 时返回全局 `fnet.log` 尾部；带 `job` 时返回任务详情、
  增量日志与产出。
- **日志实体统计错误文案**：非法 `success_regex` 的说明使用 Rust `regex` 引擎
  的错误详情（前缀“success_regex 无效”与回退提示一致）。
- **`--shards`**：CLI 接受参数并记录“分片执行”日志，但尚未真正按帧区间
  切分执行；findings/帧号与单分片一致。
- **认证/协议深层路径**：Kerberos、WinRM、SSH、SNMP、Meterpreter、NTLM
  verify、SMB password 等处理器在样例夹具上多为空流量对齐，正向路径依赖单元
  测试与合成样本，尚未在大量真实抓包上验证。

## 构建、CI 与发布说明

- 需要 Rust stable 与 `tshark`；依赖已提交 `rust/Cargo.lock`，可锁定构建。
- CI 的 `Rust workspace` job 在 ubuntu-24.04 上安装 tshark 后执行
  `cargo test --workspace --locked`、`cargo build --release --workspace
  --locked` 以及 `fnet-rs --list-features` 与 `tests/data/http_ntlm.pcap` 冒烟；
  `Docker image` job 构建 `Dockerfile`（Rust 多阶段构建 + tshark 运行时）并
  冒烟测试 `/api/health`；`Publish image to GHCR` 在标签或手动触发时发布镜像。
- 当前在 Linux x86_64 上验证；其他平台（macOS/Windows）尚未加入 CI 矩阵。
- 发布产物：`rust/target/release/fnet-rs` 二进制 + `rust/assets` +
  `rust/webui/static`（或容器镜像 `ghcr.io/fyfhcgch/fnet`）。本地复核：

```bash
cd rust && cargo test --workspace && cargo build --release --workspace && cd ..
FNET_HOME=/tmp/fnet-rs-dev ./rust/target/release/fnet-rs \
  -C tests/data/http_ntlm.pcap --features checkBox_10,checkBox_30 --json
```
