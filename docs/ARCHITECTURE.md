# 架构说明

Fnet 是纯 Rust 实现的 CTF/流量取证工具（`rust/` Cargo workspace），一个核心同时驱动
本地 WebUI 与无界面 CLI；`tshark` 负责抓包协议解析，文本日志由内置解析器处理。

## Crate 划分

| Crate | 职责 |
| --- | --- |
| `fnet-core` | 路径与配置（`FNET_HOME` / XDG / AppData）、功能注册表（57 功能 / 14 分类）、findings、报告渲染、tshark 封装与缓存、原生 pcap 解析、日志解析、任务调度/暂停/续跑/对比、规则引擎、编解码、WebUI 服务层 |
| `fnet-features` | 73 个 handler：57 个复选框功能 + 9 个 `protocols.*` + 7 个额外处理器 |
| `fnet-web` | axum HTTP 服务：静态 SPA、`/api/*`、MCP stdio、PCAP-over-IP、实时抓包、破解服务 |
| `fnet-cli` | `fnet` 二进制：参数解析、无界面运行、WebUI 启动、退出码 |
| `fnet-bench` | 原生 pcap 读取/解码微基准 |

## 数据流

1. **输入**：`fnet -C <pcap|log>` 或 WebUI 上传/路径/批量队列创建任务。
2. **任务**：`fnet-core::job::JobManager` 为每个任务创建独立输出目录
   `<FNET_HOME>/cache/jobs/<id>/`，按功能顺序执行并写 `job.json`（断点状态、
   `feature_status` 与每功能毫秒耗时 `feature_timings`）、
   `findings.json`/`findings.csv`、`report.txt`/`.md`/`.html` 与各功能产出。
3. **抓包功能**：通过 `fnet-features/src/common.rs` 的 `tshark_rows` / `table` /
   `csv_rows` 调用 `tshark`（冷启动直接执行字段查询，非法字段按需从 stderr 识别并缓存，
   无法识别时回退 `-G fields`；现代 tshark 已移除的 NTLMSSP 字段预剔除；≤8MiB 小抓包
   协议探测与最多 2 个字段/导出查询并发；HTTP 超集派生 request/response 与 SQL 请求
   响应并发；超时重试、磁盘/内存缓存）；`checkBox_10` 默认使用原生流式 pcap 扫描
   （`text_scan.rs`），对无法精确复现的协议回退 tshark。
4. **日志功能**：`fnet-core::logfile` 解析 `.log`/`.txt`/`.jsonl`/`.csv`，不依赖
   `tshark`，日志输入默认选中 5 项日志功能（`checkBox_61`–`checkBox_65`）。
5. **结果**：handler 用 `ctx.report` 写日志、`ctx.write_output` 落盘、`ctx.add_finding`
   记录结构化发现；单个 handler 失败会记录日志并继续执行后续功能。

## 注册表与处理器约定

- `fnet-core/src/registry.rs` 是唯一功能目录（57 功能 / 14 分类 / 2 抓包默认 /
  5 日志默认，另有 6 个 `PRESETS` 场景预设）；复选框 ID 为稀疏固定编号，不要重编号。
- `fnet-features/src/lib.rs:handler_registry()` 把 handler 名映射到模块函数；
  `KNOWN_EXTRA_HANDLERS` 列出无复选框但可直接选择的处理器。
- 任务调度：`JobManager` 按 `feature_parallelism` 并行执行独立功能（默认
  `0` = 自动 `min(CPU, 8)`），`tshark` 调用经全局 limiter
  （`tshark_max_concurrency`）限流；任务级 tshark 内存缓存（32 MB / 256 条）、
  进程级查询缓存（64 项 / 160 MiB）与流重组缓存（8 项 / 192 MiB）均为有界 LRU。
  可分片功能（`shardable`，当前为 `text_scan.keyword_scan`）按帧区间拆分并行
  扫描，合并全局帧号与 findings，全局 `max_hits` 用原始命中计数合并。
- `fnet-features/src/protocols.rs` 实现 `protocols.detect` 与跨协议凭据聚合；
  `protocols_h2.rs`/`protocols_hpack.rs`/`protocols_ws.rs` 实现 HTTP/2 与 WebSocket；
  `stream*.rs`/`proto_*.rs` 实现 TCP 流重组与各协议深层解析；
  `crypto*.rs`/`codec*.rs` 实现加解密与编解码；`rules` 在 `fnet-core`。

## 资源与静态前端

- 只读资源：`rust/assets`（`config.ini`、`shiro_keys.txt`、`profile.yaml`、
  `wordlists/`、`samples/`（内置示例抓包与日志）、`favicon.ico`）；`FNET_ASSETS` 可覆盖。
- WebUI 前端：`rust/webui/static/{index.html,app.js,style.css}`，服务端注入
  `__TOKEN__`/`__NONCE__`/`__VERSION__`/`__APP__`，静态文件做规范化与前缀校验。
- 资源查找顺序：`FNET_ASSETS` → 可执行文件同级/向上 `assets` 或 `rust/assets` →
  当前目录 `rust/assets` 或 `assets` → 编译时仓库路径。

## Web 与可编程接口

- `/api/health` 公开；其余 `/api/*` 要求 `X-Fnet-Token` 或 `?token=`。
- 覆盖任务/历史/批量/上传下载/findings/报告/帧上下文/标注（含 `POST /api/annotations/batch` 批量标注，上限 1000）/规则/对比/拓扑/
  破解/解码/实时抓包/菜单动作/存储维护（`GET /api/maintenance`、
  `POST /api/maintenance/clean`：清理 `tshark_cache`、已完成任务与未引用上传文件，
  活跃任务保护、保留任务引用/`.part` 与默认 600 秒上传宽限期，响应含
  `recent`/`recent_bytes`/`grace_secs` 与 `files_skipped_recent`）等接口，
  错误格式 `{"ok": false, "error": "..."}`。
- 响应安全头：`X-Content-Type-Options`/`Referrer-Policy`/`X-Frame-Options`/
  `Permissions-Policy`/`Cross-Origin-Resource-Policy`/`Cross-Origin-Opener-Policy`/
  `X-Permitted-Cross-Domain-Policies` 中间件；JSON 请求体上限 4 MiB（413），
  解码输入上限 2 MiB；`/api/*` 与首页 `no-store`；静态资源 `no-cache` +
  ETag/304；客户端支持时静态资源与 ≥1 KiB JSON API 做 gzip 压缩
  （`Vary: Accept-Encoding` 与编码区分 ETag，静态资源压缩结果有界 LRU 缓存，流式/小响应/错误不压缩）。Host/Origin 中间件阻止 DNS rebinding 与跨站写请求（回环绑定仅允许
  loopback Host，`allowed_hosts` 可配置白名单）。`/api/stream` 按帧跟随
  TCP/UDP 流（ascii/raw，4 MiB 上限）；WebUI/MCP/PCAP-over-IP 与 core logger/
  tshark echo 使用管道安全输出 helper。
- `--mcp` 提供 MCP stdio 17 个工具（含 `follow_stream`、`decode`、`get_stats`、`get_log`、
  `list_artifacts`、`get_artifact`、`get_topology`、`get_annotations` 与 `set_annotation`）；`--pcap-over-ip` 监听
  端口接收 pcap 字节流并落盘后自动创建分析任务。

## 测试、CI 与容器

- `cd rust && cargo test --workspace --locked`：787 项测试（core 208、features 349、
  web 178、cli 49、bench 3），夹具位于 `tests/data/`。
- CI：ubuntu-24.04 安装 `tshark` 后运行 `cargo test --workspace --locked`、release
  构建、CLI 冒烟；macOS arm64 / Windows x86_64 job 做 release 构建与 CLI 冒烟；
  Docker job 构建镜像并冒烟 `/api/health`；标签/手动触发发布 GHCR 镜像；
  `Release` workflow 为 Linux x86_64、macOS x86_64/aarch64、Windows x86_64
  生成归档与 SHA256 并创建 GitHub Release。
- `Dockerfile`：`rust:1-slim-bookworm` 构建 → `debian:bookworm-slim` 运行时（含
  tshark/curl），二进制与 `rust/assets`、`rust/webui/static` 置于 `/app`。
