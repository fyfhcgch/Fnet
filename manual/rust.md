---
layout: page
title: Rust 加速版
permalink: /manual/rust/
description: Fnet Rust 实现 fnet-rs：构建、命令行与 WebUI 用法、功能覆盖、测试、性能基准与已知差异。
---

Fnet 使用 **Rust** 实现（`rust/` Cargo workspace，二进制 **`fnet-rs`**）：提供统一的
无界面 CLI、WebUI 页面与输出目录结构，适合大抓包、大批量日志和需要更高吞吐的场景。

- 57 个复选框功能**全部**实现，另有 9 个 `protocols.*` 处理器与 7 个额外处理器
  （共 73 个已注册 handler）。
- `cargo test --workspace` 共 **365 项**单元/契约/快照测试通过。
- WebUI、MCP stdio、PCAP-over-IP 与实时抓包均为 Rust 原生实现，前端静态资源位于
  `rust/webui/static`，内置字典/密钥/默认配置位于 `rust/assets`。

## 环境要求

| 项目 | 要求 |
| --- | --- |
| Rust | stable 工具链（edition 2021；已提交 `rust/Cargo.lock`） |
| 协议解析 | `tshark`（抓包功能必需；纯日志分析不需要） |
| 其他 | 不需要额外运行时 |

目前主要在 Linux x86_64 上验证，macOS / Windows 尚未加入 CI 测试矩阵。

## 构建

```bash
git clone https://github.com/fyfhcgch/Fnet
cd Fnet/rust
cargo build --release
# 产物：rust/target/release/fnet-rs

cargo test --workspace     # 可选：运行 365 项单元/契约/快照测试
```

从仓库根目录运行 `fnet-rs`，程序会自动找到 `rust/assets` 与 `rust/webui/static`；
也可以用 `FNET_ASSETS=$PWD/rust/assets` 显式指定资源目录。与 WebUI 一样，建议用
独立的 `FNET_HOME` 隔离配置、缓存与日志：

```bash
FNET_HOME=/tmp/fnet-rs-dev ./rust/target/release/fnet-rs --doctor
FNET_HOME=/tmp/fnet-rs-dev ./rust/target/release/fnet-rs --list-features
```

## 命令行用法

完整参数见[命令行手册]({{ '/manual/cli/' | relative_url }})：

```bash
FNET_HOME=/tmp/fnet-rs-dev ./rust/target/release/fnet-rs \
  -C capture.pcapng --features checkBox_10,checkBox_30 --json

FNET_HOME=/tmp/fnet-rs-dev ./rust/target/release/fnet-rs \
  -C access.log --features checkBox_61,checkBox_62,checkBox_63,checkBox_64

FNET_HOME=/tmp/fnet-rs-dev ./rust/target/release/fnet-rs \
  -C capture.pcapng --all --param tls_keylog=/path/sslkeys.log

FNET_HOME=/tmp/fnet-rs-dev ./rust/target/release/fnet-rs \
  -C capture.pcapng --features checkBox_30 --rules rules.yar
```

- `--features` 接受复选框编号（`checkBox_10`）与处理器名
  （`protocols.http2`、`protocols.detect`、`webshell.decrypt` 等）。
- 支持 `--all`、`--param`、`--rules`、`--resume`、`--compare`、`--list-features`、
  `--list-tools`、`--doctor`、`--clean-cache`、`--version`。
- `--json` 输出 `{ok, job, findings, count, kinds, artifacts}`；任务产出写入
  `<FNET_HOME>/cache/jobs/<id>/`（`findings.json`、`report.txt` 等）。
- 说明：`--shards N` 目前只记录分片日志，尚未真正按帧区间并行切分，findings 与
  单分片一致。

## WebUI、MCP 与 PCAP-over-IP

```bash
# WebUI：默认 127.0.0.1:8765，前端位于 rust/webui/static
FNET_HOME=/tmp/fnet-rs-dev ./rust/target/release/fnet-rs --no-browser

# MCP stdio（8 个工具：功能列表、分析、findings、帧、报告、对比、续跑、历史）
FNET_HOME=/tmp/fnet-rs-dev ./rust/target/release/fnet-rs --mcp

# PCAP-over-IP：监听 18000 接收 pcap 字节流并自动创建分析任务
FNET_HOME=/tmp/fnet-rs-dev ./rust/target/release/fnet-rs --pcap-over-ip 18000
```

WebUI 的界面、上传/批量、分析结果表格、帧定位、报告、历史、设置、实时抓包、
主题切换与语言切换见 [WebUI 使用]({{ '/manual/webui/' | relative_url }})。

## 功能覆盖

- **57 个复选框功能**：关键字检测、HTTP/Web/Webshell/Shiro、SQL 盲注、日志分析
  5 项、C2/认证/协议流量、工控、USB/蓝牙/无线、TLS/QUIC/RDP、杂项等。
- **9 个 `protocols.*` 处理器**：`protocols.detect`、`protocols.credentials`、
  `protocols.websocket`、`protocols.http2`、`protocols.redis`、`protocols.postgres`、
  `protocols.mongodb`、`protocols.ldap`、`protocols.smb2`。
- **7 个额外处理器**：`flows.http_login`、`webshell.decrypt`、`text_scan.deep`、
  `forensics.correlate`、`forensics.timeline`、`tls.quic`、`ics.mms`。

性能路径：`checkBox_10` 默认走原生流式 pcap 扫描（无法原生还原的协议自动回退
tshark）、日志解析缓存、原生 TCP 流重组与协议解析、加解密与规则引擎。

## 测试与性能

```bash
cd rust
cargo test --workspace            # 365 项测试
cargo build --release --workspace
cd ..
node --check rust/webui/static/app.js
```

最近一次基准（Linux x86_64，24 线程，tshark 5.0.1）：

| 输入 | 功能 | Rust 耗时 | Rust 峰值 RSS | findings |
| --- | --- | ---: | ---: | ---: |
| 10 MB 抓包 | `checkBox_10,checkBox_30` | 462 ms | 161.2 MB | 210 |
| 100 MB 抓包 | `checkBox_10,checkBox_30` | 1.56 s | 317.6 MB | 210 |
| 64 MB 日志 | `checkBox_61..64` | 1.70 s | 308.1 MB | 32 |

完整数据见仓库中的
[`docs/RUST_PERFORMANCE.md`](https://github.com/fyfhcgch/Fnet/blob/master/docs/RUST_PERFORMANCE.md)
与 [`docs/RUST.md`](https://github.com/fyfhcgch/Fnet/blob/master/docs/RUST.md)。

## 已知差异与限制

- `POST /api/smb/decrypt` 尚未实现 SMB3 解密，会返回明确的 `ok: false` 错误。
- 自定义规则中依赖前后向断言或反向引用的正则会因 Rust `regex` 引擎限制被跳过。
- `POST /api/config` 的更新对已构造 `JobManager`/`ToolBox` 持有的 tshark/缓存设置需
  重启生效。
- 非法 `success_regex` 的错误详情使用 Rust `regex` 引擎文案。
- 认证/协议深层处理器（Kerberos、WinRM、SSH、SNMP、Meterpreter、NTLM verify、
  SMB password）在样例夹具上多为空流量对齐，正向路径主要靠单元测试与合成样本覆盖。
- `--shards` 目前只记录分片日志，尚未真正按帧区间并行切分。
- 当前 CI 中 `Rust workspace` job 安装 tshark 后运行 `cargo test --workspace --locked`、
  release 构建与 CLI 冒烟，`Docker image` job 构建并冒烟测试容器镜像。

## 常见问题

### 运行 `fnet-rs` 提示找不到静态资源或字典？

从仓库根目录运行（`./rust/target/release/fnet-rs ...`），或设置
`FNET_ASSETS=/path/to/Fnet/rust/assets`。静态前端应与 `assets` 同级的
`webui/static` 放在一起。

### 需要其他运行时吗？

不需要。`fnet-rs` 是独立 Rust 二进制，只依赖 `tshark`（仅抓包功能）。

### 为什么 WebUI 或 CLI 报 tshark 不可用？

确认 `tshark` 在 `PATH` 中，或运行 `fnet-rs --doctor` 查看检测结果；纯日志分析
不需要 `tshark`。
