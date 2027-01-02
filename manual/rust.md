---
layout: page
title: Rust 加速版
permalink: /manual/rust/
description: Fnet Rust 实现 fnet：构建、命令行与 WebUI 用法、功能覆盖、测试、性能基准与已知差异。
---

Fnet 使用 **Rust** 实现（`rust/` Cargo workspace，二进制 **`fnet`**）：提供统一的
无界面 CLI、WebUI 页面与输出目录结构，适合大抓包、大批量日志和需要更高吞吐的场景。

- 57 个复选框功能**全部**实现，另有 9 个 `protocols.*` 处理器与 7 个额外处理器
  （共 73 个已注册 handler）。
- `cargo test --workspace --locked` 共 **787 项**单元/集成/契约/快照测试通过。
- WebUI、MCP stdio、PCAP-over-IP 与实时抓包均为 Rust 原生实现，前端静态资源位于
  `rust/webui/static`，内置字典/密钥/默认配置位于 `rust/assets`。

## 环境要求

| 项目 | 要求 |
| --- | --- |
| Rust | stable 工具链（edition 2021；已提交 `rust/Cargo.lock`） |
| 协议解析 | `tshark`（抓包功能必需；纯日志分析不需要） |
| 其他 | 不需要额外运行时 |

Linux x86_64 上运行完整测试与 tshark 冒烟；macOS arm64 与 Windows x86_64
已加入 CI 原生构建与 CLI 冒烟（`--version`/`--list-features`/`--doctor`）。

## 构建

```bash
git clone https://github.com/fyfhcgch/Fnet
cd Fnet/rust
cargo build --release
# 产物：rust/target/release/fnet

cargo test --workspace --locked  # 可选：运行 787 项单元/集成/契约/快照测试
```

从仓库根目录运行 `fnet`，程序会自动找到 `rust/assets` 与 `rust/webui/static`；
也可以用 `FNET_ASSETS=$PWD/rust/assets` 显式指定资源目录。与 WebUI 一样，建议用
独立的 `FNET_HOME` 隔离配置、缓存与日志：

```bash
FNET_HOME=/tmp/fnet-dev ./rust/target/release/fnet --doctor
FNET_HOME=/tmp/fnet-dev ./rust/target/release/fnet --list-features
```

## 命令行用法

完整参数见[命令行手册]({{ '/manual/cli/' | relative_url }})：

```bash
FNET_HOME=/tmp/fnet-dev ./rust/target/release/fnet \
  -C capture.pcapng --features checkBox_10,checkBox_30 --json

FNET_HOME=/tmp/fnet-dev ./rust/target/release/fnet \
  -C access.log --features checkBox_61,checkBox_62,checkBox_63,checkBox_64

FNET_HOME=/tmp/fnet-dev ./rust/target/release/fnet \
  -C capture.pcapng --all --param tls_keylog=/path/sslkeys.log

FNET_HOME=/tmp/fnet-dev ./rust/target/release/fnet \
  -C capture.pcapng --features checkBox_30 --rules rules.yar
```

- `--features` 接受复选框编号（`checkBox_10`）与处理器名
  （`protocols.http2`、`protocols.detect`、`webshell.decrypt` 等）。
- 支持 `--all`、`--preset`、`--param`、`--rules`、`--resume`、`--compare`、
  `--list-features`、`--list-presets`、`--list-tools`、`--doctor`、`--clean-cache`、
  `--version`；`--list-features`、`--list-presets`、`--list-tools`、`--doctor` 搭配
  `--json` 可输出机器可读 JSON。
- `--json` 输出 `{ok, job, findings, count, kinds, artifacts}`；任务产出写入
  `<FNET_HOME>/cache/jobs/<id>/`（`findings.json`、`report.txt` 等）。
- 说明：`--shards N` 会对标记 `shardable` 的功能（当前为关键字扫描
  `checkBox_10` / `text_scan.keyword_scan`）按帧区间真正并行分片，其余跨帧
  关联/流重组/解密功能保持整包执行，合并后 findings 与帧号与单分片一致。

## WebUI、MCP 与 PCAP-over-IP

```bash
# WebUI：默认 127.0.0.1:8765，前端位于 rust/webui/static
FNET_HOME=/tmp/fnet-dev ./rust/target/release/fnet --no-browser

# MCP stdio（17 个工具：功能列表、分析、findings、帧、跟随流、报告、对比、续跑、历史、文本解码、统计、日志读取、产物读取、拓扑、读取/设置标注）
FNET_HOME=/tmp/fnet-dev ./rust/target/release/fnet --mcp

# PCAP-over-IP：监听 18000 接收 pcap 字节流并自动创建分析任务
FNET_HOME=/tmp/fnet-dev ./rust/target/release/fnet --pcap-over-ip 18000
```

WebUI 的界面、上传/批量、场景预设、内置示例、运行诊断（每功能耗时）、命令面板
（`Ctrl/Cmd+Shift+P`，含存储清理/TLS 上传/配置保存重载/导入规则/打开日志目录/分离修复 ETL
等菜单动作、匹配高亮、Home/End/PageUp/PageDown 与最近使用分组）、设置菜单“存储与清理”
（含未引用上传清理）、分析结果表格、帧定位（含跟随 TCP/UDP 流）、
报告、历史、设置、实时抓包、主题切换与语言切换见
[WebUI 使用]({{ '/manual/webui/' | relative_url }})。WebUI 默认只接受 loopback
Host 并校验跨站写请求 Origin（`allowed_hosts` 可配置额外 Host），
WebUI/MCP/PCAP-over-IP/logger 输出在管道关闭时不会 panic；CLI 其它输出写失败会
输出诊断并以非零退出码结束，不再 panic。

## 功能覆盖

- **57 个复选框功能**：关键字检测、HTTP/Web/Webshell/Shiro、SQL 盲注、日志分析
  5 项、C2/认证/协议流量、工控、USB/蓝牙/无线、TLS/QUIC/RDP、杂项等。
- **9 个 `protocols.*` 处理器**：`protocols.detect`、`protocols.credentials`、
  `protocols.websocket`、`protocols.http2`、`protocols.redis`、`protocols.postgres`、
  `protocols.mongodb`、`protocols.ldap`、`protocols.smb2`。
- **7 个额外处理器**：`flows.http_login`、`webshell.decrypt`、`text_scan.deep`、
  `forensics.correlate`、`forensics.timeline`、`tls.quic`、`ics.mms`。

性能路径：`checkBox_10` 默认走原生流式 pcap 扫描（无法原生还原的协议自动回退
tshark）、日志解析缓存、原生 TCP 流重组与协议解析、tshark 冷启动字段表惰性校验
（跳过 `-G fields`，非法字段按需缓存；已移除 NTLMSSP 字段预剔除）、≤8MiB 小抓包
协议探测与查询受控并发、HTTP 超集派生 request/response、SQL 请求响应并发、
加解密与规则引擎。

## 测试与性能

```bash
cd rust
cargo test --workspace --locked   # 787 项测试
cargo build --release --workspace --locked
cd ..
node --check rust/webui/static/app.js
```

最近一次基准（Linux x86_64，24 线程，tshark 5.0.1，独立 `FNET_HOME`，
`tshark_cache=0`，3 次中位数）：

| 输入 | 功能 | 耗时 | 峰值 RSS | findings |
| --- | --- | ---: | ---: | ---: |
| 10 MB 抓包 | `checkBox_10` / `checkBox_10,checkBox_30` | 30 ms / 31 ms | 14 / 15 MB | 210 |
| 100 MB 抓包 | `checkBox_10` / `checkBox_10,checkBox_30` | 43 ms / 44 ms | 14 / 15 MB | 210 |
| 64 MB 日志 | `checkBox_61..64` / `checkBox_61..65` | 194 ms / 203 ms | 168 / 170 MB | 32 |

`--all` 暖态（L4）：合成 10 MB `synth10.pcap` 371→231 ms、620→302 MB（RSS -51%），
冷态 4.32→4.05 s、635→337 MB（-47%）；`bench10` 暖 230→196 ms。64 MB 日志
`checkBox_61..65` 经 M2 审计命令单遍扫描从 517 ms 降到 265 ms（约 2x）；R 波
日志/审计热点优化（`memchr` 流式切行、字段单遍统计、审计扫描并行）把
`checkBox_61..64` / `checkBox_61..65` 进一步降到 193 ms / 206 ms（-9.1% / -24.7%，
RSS 持平）；T 波日志内存优化把 64 MB 日志 4 项 / 含关联 5 项降到 194 ms / 203 ms，
峰值 RSS 187 MB → 168 / 170 MB（-10.1% / -8.9%）；X 波冷启动优化跳过首次
`tshark -G fields` 字段表预加载（非法字段按需识别并缓存），`http_ntlm.pcap --preset web`
冷启动 560→228 ms（2.46x）、单 `checkBox_10` 464→88 ms（5.27x）、暖态 57→26 ms（2.19x）；
Y 波在小抓包重叠协议探测与字段/导出查询、预剔除旧 NTLM 字段、HTTP 超集派生
request/response 并并发 SQL 请求响应，`--preset web` 冷启动 246→190 ms（PM 复测
219→167 ms）、`checkBox_39` 201→81 ms、SQL 26/46 210→91 ms、`checkBox_32` 147→85 ms；
Z 波让 probe 判缺协议时立即终止 speculative tshark 且不写查询/导出缓存，并对无明文
web 标记的小抓包 web/ntlm/smb 查询改用 probe-first 串行：冷 `http_ntlm --preset web`
相对 pre-Y3 262→181 ms（-30.9%，Y3 基线噪声内），`dns_arp_icmp`/`tls_deep` 缺协议
回退恢复基线（dns 91→77 ms、tls 111→95 ms，tshark 调用 3/4→1/2）；HTTP/3 或 keylog
解密等无明文标记场景仅少 overlap 收益，结果不变，大抓包保持串行。
文本工具另提供纯前端 JWT 解码
（Header/Payload/签名摘要与 `exp`/`iat`/`nbf` 本地/UTC 时间状态）与可选签名校验
（HS256/HS384/HS512、RS256/RS384/RS512，支持 SPKI/PKCS#1 PEM 公钥；密钥/公钥不落盘、
不进入输出/复制/下载），对比弹窗支持互换基准/目标与全部/仅新增/仅消失/共有筛选。

完整数据见仓库中的
[`docs/RUST_PERFORMANCE.md`](https://github.com/fyfhcgch/Fnet/blob/master/docs/RUST_PERFORMANCE.md)
与 [`docs/RUST.md`](https://github.com/fyfhcgch/Fnet/blob/master/docs/RUST.md)。

## 已知差异与限制

- `--shards N` 目前只对 `text_scan.keyword_scan` 真分片；其他跨帧关联、流重组与
  解密处理器保持整包执行。小夹具上多 tshark 进程开销可能高于单分片。
- 自定义规则支持前后向断言与反向引用（`fancy-regex` 兼容层），但仍是 YARA 子集
  + 逐行正则 + JSON，不覆盖完整 YARA 语法；无法编译的规则会给出错误或跳过提示。
- 英文界面翻译 UI chrome 与结构化标签，抓包日志、finding 摘要/详情与报告正文
  保持中文。
- 认证/协议深层处理器（Kerberos、WinRM、SSH、SNMP、Meterpreter、NTLM verify、
  SMB password）已有单元测试与合成样本覆盖，仍建议在真实抓包上抽样验证。
- 非法 `success_regex` 的错误详情使用 Rust `regex` 引擎文案。
- CI 中 `Rust workspace` job 先运行 `node --check rust/webui/static/app.js`，安装
  tshark 后执行 `cargo test --workspace --locked`、release 构建与 CLI 冒烟（含 `--list-presets`）；`cross-platform` job 在 macOS arm64 / Windows x86_64
  上构建并冒烟；`Docker image` job 构建并冒烟测试容器镜像；`Release` workflow
  为 Linux x86_64、macOS x86_64/aarch64、Windows x86_64 生成归档与 SHA256。

## 常见问题

### 运行 `fnet` 提示找不到静态资源或字典？

从仓库根目录运行（`./rust/target/release/fnet ...`），或设置
`FNET_ASSETS=/path/to/Fnet/rust/assets`。静态前端应与 `assets` 同级的
`webui/static` 放在一起。

### 需要其他运行时吗？

不需要。`fnet` 是独立 Rust 二进制，只依赖 `tshark`（仅抓包功能）。

### 为什么 WebUI 或 CLI 报 tshark 不可用？

确认 `tshark` 在 `PATH` 中，或运行 `fnet --doctor` 查看检测结果；纯日志分析
不需要 `tshark`。
