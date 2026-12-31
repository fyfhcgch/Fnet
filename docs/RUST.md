# Rust 重构：构建、差分测试与性能基准

Fnet 提供了 Rust 版本（`fnet-rs`），在保持与 Python
`python3 -m fnet` 相同无界面 CLI 契约的前提下加速扫描、日志分析、协议解析与
WebUI 后端：

```bash
python3 -m fnet -C <input> --features <f1,f2> [--param k=v] --json
rust/target/release/fnet-rs -C <input> --features <f1,f2> [--param k=v] --json
```

两者都向 stdout 输出 `{ok, job, findings, count, kinds, artifacts}`，并把
`findings.json`（`{"job","count","findings":[...]}`，含 `seq`/`id`）与
`report.txt` 写到 `<FNET_HOME>/cache/jobs/<id>/`。Python 实现保留为差分
测试的 oracle，`fnet/` 下的 Python 代码与测试保持不变。

> 现状：`rust/` Cargo workspace 已实现全部 **57 个复选框功能**，并注册
> 9 个 `protocols.*` 协议处理器与 7 个额外处理器（共 73 个 handler）；
> `scripts/rust_parity.py` 默认矩阵 **21/21 PASS**（含 57 功能全量用例与日志
> 夹具，`--compare-report` 报告行对比）；`cargo test --workspace` 共 365 项
> 通过。性能对比见 [`docs/RUST_PERFORMANCE.md`](RUST_PERFORMANCE.md)。

## 构建与运行

```bash
cd rust
cargo test --workspace        # 365 项单元/契约/差分快照测试
cargo build --release         # 产物: rust/target/release/fnet-rs
cd ..

# 建议用独立 FNET_HOME 隔离配置/缓存/日志
FNET_HOME=/tmp/fnet-rs-dev rust/target/release/fnet-rs \
    -C tests/data/http_ntlm.pcap \
    --features checkBox_10,checkBox_30,checkBox_39 --json

# 日志输入（不需要 tshark）
FNET_HOME=/tmp/fnet-rs-dev rust/target/release/fnet-rs \
    -C access.log --features checkBox_61,checkBox_62,checkBox_63,checkBox_64 --json

# WebUI / MCP / PCAP-over-IP
FNET_HOME=/tmp/fnet-rs-dev rust/target/release/fnet-rs --no-browser
FNET_HOME=/tmp/fnet-rs-dev rust/target/release/fnet-rs --mcp
FNET_HOME=/tmp/fnet-rs-dev rust/target/release/fnet-rs --pcap-over-ip 18000
```

`--features` 接受复选框 id（如 `checkBox_10`）与处理器名（如
`protocols.http2`、`protocols.detect`、`webshell.decrypt`）。`--json` 模式
stdout 只输出 JSON，诊断信息写到 stderr。CLI 同时支持 `--all`、`--param`、
`--rules`、`--shards`、`--resume`、`--compare`、`--list-features`、
`--list-tools`、`--doctor`、`--clean-cache`、`--version` 与 `--no-browser`。

## 差分测试：`scripts/rust_parity.py`

仅使用 Python 标准库（3.10+），每次运行都为子进程创建独立的临时
`FNET_HOME` 并在结束后清理，不会污染真实的 `~/.cache/fnet`；
`FNET_ASSETS` / `FNET_TOOLS` 保持默认。

```bash
python3 scripts/rust_parity.py --selftest          # 归一化/比较逻辑自检
python3 scripts/rust_parity.py --dry-run           # 只列出计划用例
python3 scripts/rust_parity.py --python-only       # 只跑 Python 侧冒烟
python3 scripts/rust_parity.py --compare-report    # Python vs Rust 全量对比
python3 scripts/rust_parity.py --fixtures tests/data/http_ntlm.pcap \
    --features checkBox_10,checkBox_30,checkBox_39 \
    --compare-report --json-out /tmp/parity.json
```

默认矩阵（`--fixtures` 默认 `tests/data`）：

- 每个 `tests/data/*.pcap` 运行「默认两项 `checkBox_10`、`checkBox_30` +
  该夹具相关功能」的精选组合（如 `http_ntlm.pcap` 追加 `checkBox_39`、
  `checkBox_42`、`webshell.decrypt`；`dns_arp_icmp.pcap` 追加
  `checkBox_23`、`checkBox_20`、`checkBox_44` 等）；
- 对小夹具 `dns_arp_icmp.pcap`、`http_ntlm.pcap`、`ftp_smtp_telnet.pcap`
  追加一次 `--all`（57 项）全量通过（可用 `--all-fixtures` /
  `--no-all-pass` 调整或关闭）；
- 生成一个确定性的合成 auth/ceph 日志夹具，运行
  `checkBox_61,checkBox_62,checkBox_63,checkBox_64`（可用
  `--log-fixture` / `--log-features` / `--no-log-fixture` 调整）。

比较规则：

- **findings**：丢弃不稳定字段 `seq`/`id`/`time` 后按
  `(kind, frame, summary, detail)` 排序，按多重集合比较；`--max-findings N`
  可限制每个用例最多比较前 N 条；
- **kinds** 计数、**退出码**、`ok`、`count` 逐项比较；
- **产出文件**：比较任务输出目录中的相对文件名集合，排除 `job.json`、
  `findings.json`、`findings.csv`、`annotations.json` 与 `report.*`；
- **report.txt**（`--compare-report`）：去掉报告头、时间戳、任务 ID 与临时
  路径后比较日志行；
- 缺失输出目录 / `findings.json` / `report.txt` 也会作为差异报告。

输出为逐用例 `PASS` / `DIFF` / `MISSING` / `ERROR` 表格与首个差异（默认
每例 5 条，`--max-diffs` 可调），`--json-out PATH` 写出完整 JSON 摘要，
`--verbose` 打印实际命令与 stderr。退出码：`0` 全部通过，`1` 存在
`DIFF`/`ERROR`，`2` 配置错误、夹具缺失或 Rust 二进制缺失（缺失时会给出
构建提示与 `MISSING` 表格）。

当前结果（2026-12-31，tshark 5.0.1）：**21/21 PASS，0 DIFF**，包括
`http2_deep.pcap`（`protocols.http2`）、`websocket.pcap`
（`protocols.websocket`）与 3 个 57 功能全量用例。`protocols.detect` 已在
`tests/data` 全部 17 个抓包夹具上与 Python 对齐；`protocols.credentials`、
`protocols.smb2`、`protocols.ldap`、`protocols.redis`、`protocols.postgres`、
`protocols.mongodb` 及 `protocol_ignore` / `protocol_min_confidence` /
`websocket_deflate` 参数变体也已逐项比对通过。

## 性能基准：`scripts/bench_rust.py`

仅使用标准库。合成抓包由 `scripts/bench.py:write_capture` 生成
（默认档位 `--sizes 10,100,1000` MB），另生成一个确定性 auth/ceph 风格大
日志（`--log-size-mb`，默认 64 MB）用于日志功能
`checkBox_61,checkBox_62,checkBox_63,checkBox_64`。合成输入默认保存在
`/tmp/fnet-bench-rust`（`--workdir` 可改），重复运行会复用已有文件，
`--regenerate` 可强制重建。

```bash
python3 scripts/bench_rust.py --quick --python-only      # 快速冒烟（10 MB）
python3 scripts/bench_rust.py --sizes 10,100             # Python vs Rust
python3 scripts/bench_rust.py --sizes 10,100 \
    --log-size-mb 64 --out docs/RUST_PERFORMANCE.md       # 写出 Markdown + JSON
```

每次测量都在独立 worker 子进程与独立 `FNET_HOME` 中运行目标 CLI，并在
`config.ini` 写入 `tshark_cache = 0`（与 `scripts/bench.py` 一致）；记录
墙钟时间与 `resource.getrusage` 的 `RUSAGE_SELF`/`RUSAGE_CHILDREN` 峰值
RSS，输出加速比表（Python 耗时 / Rust 耗时）与 findings 数量一致性。
支持 `--python-only`、`--rust-only`、`--quick`、`--skip-log`、`--repeat`、
`--timeout`；Rust 二进制缺失时给出明确错误与构建提示（退出码 `2`）。
`--out` 会同时写出同名 `.json`，并拒绝覆盖 `docs/PERFORMANCE.md`
（及 `docs/PERFORMANCE.json`）。

最近一次结果见 [`docs/RUST_PERFORMANCE.md`](RUST_PERFORMANCE.md)（Linux
x86_64，24 线程，Python 3.14.10，tshark 5.0.1）：

| 输入 | 功能 | Python | Rust | 加速比 | 峰值 RSS（Py → Rust） |
| --- | --- | ---: | ---: | ---: | --- |
| 10 MB pcap | `checkBox_10,checkBox_30` | 2.73 s | 462 ms | 5.92x | 406 MB → 161 MB |
| 100 MB pcap | `checkBox_10,checkBox_30` | 5.87 s（0 findings，见下） | 1.56 s（210 findings） | 3.75x | 311 MB → 318 MB |
| 64 MB 日志 | `checkBox_61..64` | 1.6 min | 1.70 s | 58.1x | 243 MB → 308 MB |

100 MB 抓包上 Python 侧 `checkBox_10` 在 tshark 5.0.1 下记录“没有可分析的
报文”并返回 0 findings（`bench_rust.py` 的“结果一致”列为“否”），Rust
原生流式扫描返回 210 findings；这是已知的上游 Python/tshark 大文件行为
差异，详见下文。

## Rust 工作区结构

- `fnet-core`：路径/配置/注册表/findings/报告/tshark 封装/pcap 原生解析/
  日志解析/任务调度/规则引擎/编解码/WebUI 服务层等公共基础设施。
- `fnet-features`：73 个已注册 handler（57 个复选框功能 + 9 个
  `protocols.*` + 7 个额外处理器）；加密与协议模块按批次拆分为
  `crypto_w1e.rs`/`crypto_w1f.rs`、`codec_w1f.rs`、`protocols*.rs` 等。
- `fnet-web`：axum WebUI HTTP API（`X-Fnet-Token` / `?token=` 鉴权、
  `/api/health` 与静态资源公开、CSP nonce 注入）、MCP stdio（8 个工具）、
  PCAP-over-IP、实时抓包与任务控制。
- `fnet-cli`：`fnet-rs` 二进制，对齐 `fnet/cli.py` 的参数与退出码。
- `fnet-bench`：原生 pcap 读取/解码微基准。

`rust/crates/fnet-core/src/registry.rs` 由
`scripts/gen_rust_registry.py` 从 `fnet/features/registry.py` 生成
（57 features / 14 categories / 2 pcap defaults / 5 log defaults）。

### W1h：WebUI API、MCP、PCAP-over-IP 与任务控制

`fnet-web` 已补齐与 `fnet/webui/server.py` 对齐的 HTTP API：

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
- **自定义规则**：规则文件解析/导入/查询与任务执行期间扫描已对齐（YARA
  子集 `any`/`all`/`N of them`/简单表达式、逐行正则、JSON），支持抓包与日志
  输入并写入 `rule` findings；受 Rust `regex` 引擎限制，依赖前后向断言或
  反向引用的 Python 正则会被跳过。
- **配置传播**：`POST /api/config` 更新 WebUI 持有的配置快照并持久化，
  新提交的 analyze/batch/capture 会把相关默认参数注入任务；已构造的
  `JobManager`/`ToolBox` 仍持有启动时的 `Arc<Config>`（tshark 缓存/路径等
  设置需重启生效）。
- **`/api/log`**：无 `job` 时返回全局 `fnet.log` 尾部（与 Python 一致）；
  带 `job` 时保留 W0 扩展语义（返回任务详情、增量日志与产出），Python
  实现忽略 `job` 参数。
- **日志实体统计错误文案**：非法 `success_regex` 的说明中，正则引擎的
  错误详情为 Rust `regex` 文案（前缀“success_regex 无效”与回退提示一致）。
- **`--shards`**：CLI 接受参数并记录“分片执行”日志，但尚未真正按帧区间
  切分执行；findings/帧号与单分片一致。
- **认证/协议深层路径**：Kerberos、WinRM、SSH、SNMP、Meterpreter、NTLM
  verify、SMB password 等 W1e 处理器在现有夹具上多为空流量对齐，正向路径
  依赖单元测试与合成样本，尚未在大量真实抓包上验证。
- **大文件行为差异**：100 MB 合成抓包上 Python `checkBox_10` 在 tshark
  5.0.1 下分块 display filter 被拒并返回 0 findings（“没有可分析的报文”），
  Rust 原生流式扫描返回 210 findings（详见 `docs/RUST_PERFORMANCE.md`）。
- **Python 上游 bug（有意差异）**：`fnet/features/webshell.py:566` 使用未定义
  的 `JAVA_SERIAL_MAGIC`（应为 `shell_rules.JAVA_MAGIC`），Python
  `webshell.decrypt` 在解密出非空明文时抛 `NameError`；Rust 版本正常解密。
  本次重构不修改 Python 代码，保留该差异。

## 构建、CI 与发布说明

- 需要 Rust stable（edition 2021）与 `tshark`（抓包功能需要；纯日志功能
  不依赖 tshark）；Rust 依赖已提交 `rust/Cargo.lock`，可离线/锁定构建。
- CI 的 `Rust workspace` job 在 ubuntu-24.04 上安装 tshark 后执行
  `cargo test --workspace --locked`、`cargo build --release --workspace
  --locked`、`fnet-rs --list-features` 与 `http_ntlm.pcap` 冒烟运行，并用
  Python oracle 跑 `scripts/rust_parity.py` 冒烟（`checkBox_10,checkBox_30`
  覆盖 `dns_arp_icmp.pcap`、`http_ntlm.pcap`）。Rust oracle 快照测试在
  tshark 4.x（Ubuntu 24.04 自带）下只对稳定字段做断言，tshark 5.x 下固定
  完整计数。Python 测试、Windows smoke 与 Docker 构建 job 保持不变。
- 当前在 Linux x86_64 上验证；其他平台（macOS/Windows）尚未加入 CI 矩阵。
  发布时把 `rust/target/release/fnet-rs` 与 `fnet/` 静态资源
  （`fnet/webui/static`、`fnet/assets`，可用 `FNET_ASSETS` 覆盖）一起打包。
- 本地复核命令：

```bash
cd rust && cargo test --workspace && cargo build --release --workspace && cd ..
python3 scripts/rust_parity.py --compare-report
python3 scripts/bench_rust.py --sizes 10,100 --log-size-mb 64 \
    --out docs/RUST_PERFORMANCE.md
python3 -m unittest discover -s tests -v
```
