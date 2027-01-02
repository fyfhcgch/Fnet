# Fnet Rust 实现说明

Fnet 使用 Rust 实现（`rust/` Cargo workspace，二进制 `fnet`），覆盖全部
**57 个复选框功能**、9 个 `protocols.*` 协议处理器与 7 个额外处理器（共 73 个
已注册 handler），以及 WebUI HTTP API、MCP stdio、PCAP-over-IP 与实时抓包。

> 功能覆盖与输出契约由 `cargo test --workspace --locked` 的 787 项单元/集成/
> 契约/快照测试与 `tests/data` 样例夹具校验；仓库只包含 Rust 实现、WebUI 前端
> 静态资源与抓包夹具。

## 构建与运行

需要 Rust stable（edition 2021）与 `tshark`（抓包功能必需；纯日志分析不需要）。

```bash
cd rust
cargo test --workspace --locked        # 787 项单元/集成/契约/快照测试
cargo build --release --workspace --locked  # 产物：rust/target/release/fnet
cd ..

# 建议用独立 FNET_HOME 隔离配置/缓存/日志；从仓库根目录运行以自动找到 rust/assets 与 rust/webui/static
FNET_HOME=/tmp/fnet-dev ./rust/target/release/fnet \
    -C tests/data/http_ntlm.pcap \
    --features checkBox_10,checkBox_30,checkBox_39 --json

# 日志输入（不需要 tshark）
FNET_HOME=/tmp/fnet-dev ./rust/target/release/fnet \
    -C access.log --features checkBox_61,checkBox_62,checkBox_63,checkBox_64 --json

# WebUI / MCP / PCAP-over-IP
FNET_HOME=/tmp/fnet-dev ./rust/target/release/fnet --no-browser
FNET_HOME=/tmp/fnet-dev ./rust/target/release/fnet --mcp
FNET_HOME=/tmp/fnet-dev ./rust/target/release/fnet --pcap-over-ip 18000
```

- 资源查找顺序：`FNET_ASSETS` → 可执行文件同级/向上查找 `assets` 或
  `rust/assets` → 当前目录的 `rust/assets` 或 `assets` → 编译时仓库路径。
  静态前端位于 `rust/webui/static`，与 `rust/assets` 同级（`webui/static`）。
- `--features` 接受复选框 id（如 `checkBox_10`）与处理器名（如
  `protocols.http2`、`protocols.detect`、`webshell.decrypt`）。`--json` 模式
  stdout 只输出 JSON，诊断信息写到 stderr。
- CLI 支持 `-C`、`--all`、`--features`、`--preset`、`--param`、`--rules`、`--shards`、
  `--resume`、`--compare`（`--compare-format text/json/csv/html/markdown`、
  `--compare-output <file>`，与 WebUI `/api/compare` 共用 `fnet_web::compare`
  渲染器）、`--json`、`--list-features`、`--list-presets`、`--list-tools`、
  `--doctor`、`--clean-cache`、`--version`、`--no-browser`、`--host`/`--port`、
  `--mcp`、`--pcap-over-ip`；`--list-features --json`、`--list-presets --json`、`--list-tools --json`、
  `--doctor --json` 输出机器可读 JSON（人类输出保持不变）。
- 输出契约：stdout JSON 为 `{ok, job, findings, count, kinds, artifacts}`，
  任务目录 `<FNET_HOME>/cache/jobs/<id>/` 写出 `findings.json`、`report.txt`、
  `report.md`、`report.html` 与各功能产出。
- 版本号单一来源：`fnet-core::VERSION` 与 CLI `about` 均读取
  `CARGO_PKG_VERSION`，与 `rust/Cargo.toml` 的 workspace 版本一致（当前 2.21.3）。

## 工作区结构

- `fnet-core`：路径/配置（`Config` 使用 `Arc<RwLock>` 支持 WebUI 热更新）/
  注册表/findings/报告/tshark 封装与磁盘+内存缓存/原生 pcap 解析与流式扫描/
  日志解析/任务调度（并行功能、暂停、续跑、对比、分片合并）/规则引擎
  （`fancy-regex` 兼容前后向断言与反向引用）/编解码/WebUI 服务层等公共基础设施。
- `fnet-features`：73 个已注册 handler（57 个复选框功能 + 9 个
  `protocols.*` + 7 个额外处理器）；加密与协议模块拆分为
  `crypto_w1e.rs`/`crypto_w1f.rs`、`codec_w1f.rs`、`protocols*.rs` 等；
  热点路径含 `query_cache.rs`（进程级有界 tshark 查询缓存）与
  `streams.rs`/`stream.rs`（流重组缓存）。
- `fnet-web`：axum WebUI HTTP API（`X-Fnet-Token` / `?token=` 鉴权、
  `/api/health` 与静态资源公开、CSP nonce 注入）、MCP stdio（17 个工具）、
  PCAP-over-IP 流式接收、实时抓包、任务控制、findings/report/ZIP 流式响应与
  后端缓存、gzip/zlib 解码。
- `fnet-cli`：`fnet` 二进制，参数解析、无界面运行、WebUI 启动与退出码。
- `fnet-bench`：原生 pcap 读取/扫描/日志/解码微基准。

## 功能覆盖

- **57 个复选框功能**：关键字检测、HTTP/Web/Webshell/Shiro、SQL 盲注（含
  `sql_post_only` 仅 POST 过滤）、日志分析 5 项、C2/认证/协议流量、工控、
  USB/蓝牙/无线、TLS/QUIC/RDP、杂项等。
- **9 个 `protocols.*` 处理器**：`protocols.detect`、`protocols.credentials`、
  `protocols.websocket`、`protocols.http2`、`protocols.redis`、`protocols.postgres`、
  `protocols.mongodb`、`protocols.ldap`、`protocols.smb2`。
- **7 个额外处理器**：`flows.http_login`、`webshell.decrypt`、`text_scan.deep`、
  `forensics.correlate`、`forensics.timeline`、`tls.quic`、`ics.mms`。
- **SMB3 解密**：`POST /api/smb/decrypt` 支持密码、NT 哈希或会话密钥解密 SMB3
  加密流量，自动填入线索（`/api/smb/hints`），会话密钥写入 `smb3_keys.txt`。
- **规则引擎**：YARA 子集（`any`/`all`/`N of them`/简单表达式）、逐行正则与
  JSON 规则；通过 `fancy-regex` 支持前后向断言与反向引用，无法编译的规则会给出
  错误或跳过提示；`MAX_RULES`/`MAX_MATCHES` 上限 2000。
- **真正分片**：`--shards N` 对标记 `shardable` 的功能（当前为
  `text_scan.keyword_scan`）按帧区间并行扫描并合并结果；跨帧关联、流重组与
  解密处理器保持整包执行；合并保留全局帧号与 findings，全局 `max_hits` 按原始
  命中计数合并，溢出结果流式回放。

性能路径：`checkBox_10` 默认走原生流式 pcap 扫描（无法原生还原的协议自动回退
tshark）、日志解析缓存、原生 TCP 流重组与协议解析、tshark 磁盘/内存/进程查询
缓存与冷启动字段表惰性校验（跳过 `-G fields`，非法字段按需缓存；现代 tshark 已移除
NTLMSSP 字段预剔除）、小抓包协议探测与字段/导出查询受控并发（probe 判缺协议时
立即 abort 并禁止写缓存，无明文 web 标记时 probe-first 串行）、HTTP 超集派生
request/response 与 SQL 请求响应并发、功能并行调度（`feature_parallelism` /
`tshark_max_concurrency`，默认 `0` = 自动 `min(CPU, 8)`）、WebUI findings/report/ZIP
流式与指纹缓存。

## 性能基准

完整方法与前后对比见 [`docs/RUST_PERFORMANCE.md`](RUST_PERFORMANCE.md)（Linux
x86_64，24 线程，tshark 5.0.1，独立 `FNET_HOME`，`tshark_cache=0`，3 次中位数）：

| 输入 | 功能 | 耗时 | 峰值 RSS | findings |
| --- | --- | ---: | ---: | ---: |
| 10 MB 抓包 | `checkBox_10` / `checkBox_10,checkBox_30` | 30 ms / 31 ms | 14 / 15 MB | 210 |
| 100 MB 抓包 | `checkBox_10` / `checkBox_10,checkBox_30` | 43 ms / 44 ms | 14 / 15 MB | 210 |
| 64 MB 日志 | `checkBox_61..64` / `checkBox_61..65` | 194 ms / 203 ms | 168 / 170 MB | 32 |

`--all` 暖态内存/耗时（L4，wait4 maxrss 含子进程峰值，3 次中位）：合成 10 MB
`synth10.pcap` 冷 4.32→4.05 s、635→337 MB（-47%），暖 371→231 ms（-38%）、
620→302 MB（-51%）；`bench10` 暖 230→196 ms；`http_ntlm` 冷/暖基本持平。
M2 审计命令单遍扫描把 64 MB 日志 `checkBox_61..65` 从 517 ms 降到 265 ms
（关联额外开销 308→60 ms，-80%），输出/产物与基线一致；R 波日志/审计热点优化
（`memchr` 流式切行、字段单遍统计、审计扫描并行）把 64 MB 日志
`checkBox_61..64` / `checkBox_61..65` 进一步降到 193.4 ms / 206.3 ms（-9.1% /
-24.7%，9 次中位数，RSS 持平），产物/报告与基线 parity 一致；T 波日志内存优化
（`FieldMap` 紧凑存储、`norm_key_cow` 零分配复用、summary 单趟在线聚合）把
64 MB 日志 `checkBox_61..64` / `checkBox_61..65` 降到 193.6 ms / 203.0 ms，
峰值 RSS 187 MB → 168.4 / 170.3 MB（-10.1% / -8.9%），findings/产物 parity 一致。

X 波冷启动优化（#86）：此前 `TShark::fields()` 每次查询前调用 `known_fields()`，新
`FNET_HOME` 首次执行 `tshark -G fields`（约 340 ms、22.6 MB 输出）并解析/写入
8 MB 字段缓存，期间持有全局 `FIELD_LOAD_LOCK`，并行功能普遍等待约 480 ms；现在
冷启动直接执行字段查询，仅在 tshark 报非法字段时从 stderr 识别并剔除重试，非法
字段缓存到进程内存与 `cache/tshark/invalid_fields_<hash>.txt`，无法识别时才回退
`known_fields()`。`http_ntlm.pcap` 上 `--preset web` 冷启动 560→228 ms（2.46x）、
单 `checkBox_10` 464→88 ms（5.27x）、暖态 57→26 ms（2.19x），findings/输出契约一致。

Y 波小抓包二轮优化（#90）：≤8MiB 抓包允许最多 2 个字段/导出查询与 `io,phs` 协议
探测并发（缺协议时丢弃查询 rows/日志并重置导出目录，保留原 skip 语义；>8MiB 串行）；
首次查询前预剔除 `ntlmssp.ntlmauthenticate`/`ntlmssp.ntlmchallenge` 并写入 invalid
缓存，消除 `checkBox_39` 首次失败重试；`http` 超集新增 `http.response` 字段并派生
`http.request`/`http.response`；SQL 请求/响应查询并发执行。`http_ntlm.pcap` 上
冷 `--preset web` 246→190 ms（PM 独立复测 219→167 ms）、`checkBox_39` 201→81 ms、
SQL 26/46 210→91 ms、`checkBox_32` 147→85 ms；缺协议抓包（DNS/TLS）因探测并发
有少量额外 tshark 启动开销。

## WebUI API、MCP、PCAP-over-IP 与任务控制

- 元数据与配置：`GET /api/meta`（含 57 功能/14 分类、6 个 `presets` 场景预设、
  内置示例 `samples`、主题/工具/路径/initial）、`GET/POST /api/config`（热更新到
  后续任务与 tshark 设置，无需重启）、`/api/rules`（与 CLI 共用 `fancy-regex` 规则引擎）；
- 存储维护：`GET /api/maintenance`（tshark 缓存/任务/上传临时文件占用与活跃/可清理
  任务数，`uploads` 含 `deletable`/`deletable_bytes` 与宽限期字段
  `recent`/`recent_bytes`/`grace_secs`）、`POST /api/maintenance/clean`
  （`targets` 支持 `tshark_cache`、`completed_jobs`、`uploads`；`uploads` 仅删未被
  任何任务引用且已过宽限期的上传普通文件，保留任务引用/`.part`/符号链接/宽限期内
  文件与 keys/rules/tshark/任务目录，响应含 `files_deleted`/`files_skipped_recent`；
  宽限期由 `[config] maintenance_upload_grace_secs` 控制，默认 600 秒、0 关闭；
  活跃 queued/running 时拒绝 tshark 清理 409，未知 target 400，需 token 与同源 Origin）；
- 任务与历史：`POST /api/analyze`、`POST /api/batch` 及 `pause`/`resume`/
  `reorder`/`concurrency`/`report`、`GET /api/jobs`、`GET /api/jobs/<id>`
  （增量日志与产出）、`cancel`/`pause`/`resume`、`GET /api/history`、
  `GET /api/history/<id>`、`POST /api/history/<id>/delete`；
- 上传与下载：`POST /api/upload`（流式 multipart 与原始 body、声明/累计大小
  限制、后缀校验、`.part` 清理、`X-Kind: keylog/key/rules`）、`GET /api/download`
  （单文件与流式 ZIP 打包）、`GET /api/findings`（JSON/CSV、过滤、标注合并、
  分页与截断）、`GET /api/report`（md/html/txt，章节筛选）、`GET /api/packet`
  （帧上下文与 pcapng 片段）、`GET /api/stream`（按帧跟随 TCP/UDP 流，ascii/raw，
  4 MiB 截断上限）、`GET /api/log`；
- 分析辅助：`GET /api/compare`（JSON/CSV/HTML/Markdown 导出）、`GET /api/topology`、`GET/POST /api/annotations`、
  `GET /api/smb/hints`、`POST /api/smb/decrypt`、`GET/POST /api/crack`、
  `GET/POST /api/ntlmcrack` 及 cancel、`POST /api/replay`、`POST /api/decode`
  （Base64/Hex/URL/Gzip/Zlib，输入上限 2 MiB UTF-8 字节）、`POST /api/payload/crack`；
- 菜单动作：`POST /api/action`（统计 `ports`/`http_uri`/`ip`/`hierarchy`/
  `timeline`/`topology`/`protocol`/`timeline_packets` 与日志统计 `timeline`/
  `hierarchy`/`ip`/`entities`/`topology`/`protocol`/`timeline_packets`、
  `export_objects`/`carve`/`repair`/`etl`/`http_login`、插件管理、打开路径、
  保存/重载配置、`update_check`）、`POST /api/shutdown`；
- 实时抓包：`GET /api/capture/interfaces`、`GET /api/capture/status`、
  `POST /api/capture/start`、`POST /api/capture/stop`（SIGINT 停止，服务关闭时
  自动收尾）；
- MCP stdio：`fnet --mcp` 暴露 `list_features`、`analyze`、`get_findings`、
  `get_packet`、`follow_stream`、`compare_jobs`、`get_report`、`resume_job`、
  `list_jobs`、`get_stats`、`get_log`、`list_artifacts`、`get_artifact`、`decode`、
  `get_topology`、`get_annotations`、`set_annotation` 17 个工具；
- PCAP-over-IP：`fnet --pcap-over-ip PORT` 校验 pcap/pcapng 流、流式落盘
  `<FNET_HOME>/cache/pcap-over-ip/`（512 MiB 上限，失败/截断清理）并自动创建
  分析任务。
- 安全与缓存：所有 HTTP 响应带 `X-Content-Type-Options: nosniff`、
  `Referrer-Policy: no-referrer`、`X-Frame-Options: DENY`、`Permissions-Policy`、
  `Cross-Origin-Resource-Policy: same-origin`、`Cross-Origin-Opener-Policy: same-origin`、
  `X-Permitted-Cross-Domain-Policies: none`；JSON 请求体上限 4 MiB（超限 413），
  文本解码输入上限 2 MiB（UTF-8 字节，超限 400）；
  `/api/*`、`/`、`/index.html` 为 `Cache-Control: no-store`，`/static/*` 与
  `/favicon.ico` 使用 `no-cache` + ETag（`If-None-Match` 返回 304）；客户端支持时
  静态资源与 ≥1 KiB JSON API 做 gzip 压缩（`Content-Encoding: gzip`、
  `Vary: Accept-Encoding`、编码区分 ETag；流式/小响应/错误不压缩）；静态资源
  按路径缓存 identity/gzip 字节与元数据（最多 32 条 / 8 MiB LRU，mtime/len 变化
  自动失效），命中后 `If-None-Match` 直接 304；CSP 增加 `frame-ancestors 'none'`。Host/Origin 中间件在回环绑定下仅允许
  `localhost`/`127.0.0.1`/`[::1]`，写请求 Origin 必须匹配 Host 并拒绝
  `Sec-Fetch-Site: cross-site`；`allowed_hosts` 配置支持自定义/反代白名单。
- 管道安全输出：`fnet-web::output` 与 `fnet-core::output` 提供 BrokenPipe 不
  panic 的行写入 helper，覆盖 WebUI 启动横幅、MCP stdio、PCAP-over-IP、logger
  echo、tshark echo 与 `fnet-bench`；`fnet-cli` 的 `write_line_checked` 对
  BrokenPipe 安静退出 0，其它 I/O 错误向 stderr 写诊断并退出 1，不再 panic。

### WebUI 前端

前端静态资源位于 `rust/webui/static/{index.html,style.css,app.js}`：现代“石墨信号台”
风格（中性石墨底 + 电光蓝主强调色 + 薄荷绿成功色、毛玻璃顶栏、胶囊分段标签、
卡片化工作区与等宽日志控制台、系统字体栈），五套高对比主题（暖夜/暖昼/浅樱/
暮玫/莓紫），完整中英文 UI 文案
（证据/日志/报告正文保持中文），顶栏 disclosure 菜单、弹窗/移动抽屉焦点陷阱与
焦点归还、结果表头键盘排序与 `aria-sort`、时间线键盘选桶（`listbox`/`option`、
`aria-activedescendant`、live region）/方向键选择/Enter 或空格下钻/拖拽缩放框选、
拓扑键盘下钻；findings 过滤/排序缓存与虚拟滚动（1500 条仅渲染约 15 行 DOM），切换
标签页保留筛选/页码/选择/滚动位置；日志过滤正则单次编译与批量 DOM 渲染，
  日志区采用分页窗口（每页最多 1000 行）+ 分批渲染 + 新日志/阅读位置保护，
  支持加载更早、回到最新与全量复制/导出；i18n 覆盖占位符/aria/title/动态内容
  与英文标点，findings 排序/列显示/分页重渲染后保持键盘焦点，补齐 landmark、
  live region 与表格 scope；帮助菜单与 `?` 打开分组快捷键帮助面板（复用弹窗焦点
  陷阱与归还）；帧上下文弹窗支持跟随 TCP/UDP 流（ASCII/Raw）；文本工具新增
  纯前端 JWT 解码（Header/Payload/签名摘要与 `exp`/`iat`/`nbf` 本地/UTC 状态）与
  可选签名校验（HS256/384/512、RS256/384/512，SPKI/PKCS#1 PEM，Web Crypto 校验；
  密钥/公钥不落盘、不进入输出），任务对比弹窗新增 Markdown 导出、互换基准/目标与
  全部/仅新增/仅消失/共有筛选；视觉上建立字号/间距/圆角/阴影 token 与现代石墨
  信号台重设计（五套主题刷新、胶囊标签、毛玻璃顶栏、等宽日志控制台），并带
  WCAG 对比度契约（文本 ≥4.5、控件边框 ≥3）；W 波新增场景预设胶囊条、内置示例
  一键体验与「运行诊断」耗时分解面板，job JSON 记录 `feature_timings`（毫秒）；
  X 波新增命令面板（`Ctrl/Cmd+Shift+P`，搜索操作/导航/预设/主题/语言/57 功能与
  最近使用）与设置菜单「存储与清理」弹窗（占用统计、两步确认、活跃任务保护）；
  Y 波补全命令面板的存储清理/TLS 上传/配置保存重载/导入规则/打开日志目录/分离修复 ETL
  等菜单动作，新增匹配高亮、Home/End/PageUp/PageDown 与最近使用独立分组，并在维护弹窗
  增加“清理未引用上传”按钮（两步确认、可清理数量与空态、中英文）；Z 波为「运行诊断」
  增加状态汇总、最慢功能高亮、复制摘要与 JSON/CSV 导出（RFC4180 + CRLF），维护弹窗
  增加上传清理宽限期说明/受保护数量/仅剩受保护文件空态及三个目录的“复制路径”按钮。

## 已知差异与限制

- **小抓包探测并发**：≤8MiB 抓包上最多 2 个字段/导出查询与协议探测并发；probe 判定
  缺协议时会立即终止 speculative 查询且不写查询/导出缓存。无明文 web 标记的小抓包
  web/ntlm/smb 过滤改用 probe-first 串行（DNS/TLS 缺协议抓包恢复到串行基线）；
  HTTP/3（QUIC 二进制）或 keylog 解密 HTTPS 等无明文标记场景因此少 overlap 收益，
  结果不变；>8MiB 保持串行。
  `LEGACY_REMOVED_FIELDS` 仅覆盖现代 tshark 4.x/5.x 已移除的 NTLMSSP 字段。
- **分片范围**：`--shards N` 目前只对 `text_scan.keyword_scan` 真分片；其他跨帧
  关联、流重组与解密处理器保持整包执行。小夹具上多 tshark 进程启动开销可能高于
  单分片。
- **规则语法**：支持前后向断言与反向引用，但仍是 YARA 子集 + 逐行正则 + JSON，
  不覆盖完整 YARA 语法；无法编译的规则会给出错误/跳过提示。
- **英文界面范围**：英文模式翻译 UI chrome 与结构化标签（kind/level/feature），
  抓包日志、finding 摘要/详情与报告正文保留中文。
- **协议深层路径**：Kerberos、WinRM、SSH、SNMP、Meterpreter、NTLM verify、SMB
  password 等深层路径已有单元测试与合成样本覆盖，仍建议在真实抓包上抽样验证。
- **`/api/log`**：无 `job` 时返回全局 `fnet.log` 尾部；带 `job` 时返回任务详情、
  增量日志与产出。
- **日志实体统计错误文案**：非法 `success_regex` 的说明使用 Rust `regex` 引擎的
  错误详情（前缀“success_regex 无效”与回退提示一致）。

## 构建、CI 与发布说明

- 需要 Rust stable 与 `tshark`；依赖已提交 `rust/Cargo.lock`，可锁定构建。
- CI（`.github/workflows/ci.yml`）：
  - `Rust workspace`：ubuntu-24.04 执行 `node --check rust/webui/static/app.js`，
    安装 tshark 后运行 `cargo test --workspace --locked`（787 项）、
    `cargo build --release --workspace --locked` 与 `fnet` CLI 冒烟
    （`--list-features`、`--list-presets`、`tests/data/http_ntlm.pcap`）；
  - `cross-platform`：macOS arm64 与 Windows x86_64 原生 runner 执行 release 构建
    与 `--version`/`--list-features`/`--doctor` 冒烟；
  - `Docker image`：构建 `Dockerfile` 并冒烟 `/api/health`；
  - `Publish image to GHCR`：标签或手动触发发布镜像；
  - 使用 `Swatinem/rust-cache@v2` 缓存 Cargo 构建。
- 发布（`.github/workflows/release.yml`）：tag `v*` 或 `workflow_dispatch` 触发；
  校验 tag 与 `rust/Cargo.toml` 版本一致且不覆盖已有 tag 的其他提交；在 Linux
  x86_64、macOS x86_64/aarch64、Windows x86_64 原生 runner 构建并打包
  `fnet` + `rust/assets` + `rust/webui/static` + README/LICENSE，生成
  `.tar.gz`/`.zip` 与 SHA256，校验 4 个归档后创建/更新 GitHub Release。
- Docker：`rust:1-slim-bookworm` 构建阶段使用 BuildKit cache mount 缓存 Cargo
  registry/target，产物 `install` 到 `/usr/local/bin/fnet`；运行时
  `debian:bookworm-slim` 安装 tshark/curl，非 root `USER fnet`，带
  `HEALTHCHECK` 与 `STOPSIGNAL SIGTERM`。
- 本地复核：

```bash
cd rust && cargo test --workspace --locked && cargo build --release --workspace --locked && cd ..
node --check rust/webui/static/app.js
FNET_HOME=/tmp/fnet-dev ./rust/target/release/fnet \
  -C tests/data/http_ntlm.pcap --features checkBox_10,checkBox_30 --json
```
