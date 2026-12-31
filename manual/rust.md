---
layout: page
title: Rust 加速版
permalink: /manual/rust/
description: Fnet Rust 版本 fnet-rs：构建、命令行与 WebUI 用法、功能覆盖、差分测试、性能基准与已知差异。
---

Fnet 的主实现是 Rust 重写版 **`fnet-rs`**：它与 `python3 -m fnet` 共用同一套无界面
CLI 契约、WebUI 页面与输出目录结构，适合大抓包、大批量日志和需要更高吞吐的场景。
原有 Python 版本继续保留，作为差分测试的 oracle 与兼容参考；日常使用推荐 `fnet-rs`。

- 57 个复选框功能**全部**有 Rust 实现，另有 9 个 `protocols.*` 处理器与 7 个额外
  处理器（共 73 个已注册 handler）。
- `scripts/rust_parity.py` 默认矩阵 **21/21 PASS**（17 个抓包夹具 + 3 个 57 功能
  全量用例 + 合成日志夹具，含报告日志行对比）。
- `cargo test --workspace` 共 **365 项**测试通过。

## 环境要求

| 项目 | 要求 |
| --- | --- |
| Rust | stable 工具链（edition 2021；已提交 `rust/Cargo.lock`） |
| 协议解析 | `tshark`（抓包功能必需；纯日志分析不需要） |
| Python | 运行 `fnet-rs` **不需要**；仅差分测试脚本需要 Python 3.10+ |

目前主要在 Linux x86_64 上验证，macOS / Windows 尚未加入 CI 测试矩阵。

## 构建

```bash
git clone https://github.com/fyfhcgch/Fnet
cd Fnet/rust
cargo build --release
# 产物：rust/target/release/fnet-rs

cargo test --workspace     # 可选：运行 365 项单元/契约/快照测试
```

从仓库根目录运行 `fnet-rs`，这样 WebUI 静态页面与内置字典/密钥表可以按默认相对
路径找到；也可以用 `FNET_ASSETS` 指向 `fnet/assets` 目录。与 Python 版一样，建议
用独立的 `FNET_HOME` 隔离配置、缓存与日志：

```bash
FNET_HOME=/tmp/fnet-rs-dev ./rust/target/release/fnet-rs --doctor
FNET_HOME=/tmp/fnet-rs-dev ./rust/target/release/fnet-rs --list-features
```

## 命令行用法

参数与[命令行手册]({{ '/manual/cli/' | relative_url }})一致，只是把
`python3 -m fnet` 换成 `rust/target/release/fnet-rs`：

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

- `--features` 同样接受复选框编号（`checkBox_10`）与处理器名
  （`protocols.http2`、`protocols.detect`、`webshell.decrypt` 等）。
- 支持 `--all`、`--param`、`--rules`、`--resume`、`--compare`、`--list-features`、
  `--list-tools`、`--doctor`、`--clean-cache`、`--version`。
- `--json` 输出与 Python 版相同的 `{ok, job, findings, count, kinds, artifacts}`；
  任务产出同样写入 `<FNET_HOME>/cache/jobs/<id>/`（`findings.json`、`report.txt` 等）。
- 说明：`--shards N` 目前只记录分片日志，尚未真正按帧区间并行切分，findings 与
  单分片一致。

## WebUI、MCP 与 PCAP-over-IP

```bash
# WebUI：与 Python 版相同页面与 /api/*，默认 127.0.0.1:8765
FNET_HOME=/tmp/fnet-rs-dev ./rust/target/release/fnet-rs --no-browser

# MCP stdio（8 个工具：功能列表、分析、findings、帧、报告、对比、续跑、历史）
FNET_HOME=/tmp/fnet-rs-dev ./rust/target/release/fnet-rs --mcp

# PCAP-over-IP：监听 18000 接收 pcap 字节流并自动创建分析任务
FNET_HOME=/tmp/fnet-rs-dev ./rust/target/release/fnet-rs --pcap-over-ip 18000
```

WebUI 的界面、上传/批量、分析结果表格、帧定位、报告、历史、设置、实时抓包、
主题切换与语言切换与 [WebUI 使用]({{ '/manual/webui/' | relative_url }})一致。

## 功能覆盖

- **57 个复选框功能**全部实现：关键字检测、HTTP/Web/Webshell/Shiro、SQL 盲注、
  日志分析 5 项、C2/认证/协议流量、工控、USB/蓝牙/无线、TLS/QUIC/RDP、杂项等。
- **9 个 `protocols.*` 处理器**：`protocols.detect`、`protocols.credentials`、
  `protocols.websocket`、`protocols.http2`、`protocols.redis`、`protocols.postgres`、
  `protocols.mongodb`、`protocols.ldap`、`protocols.smb2`。
- **7 个额外处理器**：`flows.http_login`、`webshell.decrypt`、`text_scan.deep`、
  `forensics.correlate`、`forensics.timeline`、`tls.quic`、`ics.mms`。

Rust 版的性能路径包括：`checkBox_10` 默认走原生流式 pcap 扫描（无法原生还原的
协议自动回退 tshark）、日志解析缓存、原生 TCP 流重组与协议解析、加解密与规则引擎。

## 差分测试与性能基准

在仓库根目录执行（脚本只用 Python 标准库，子进程使用独立临时 `FNET_HOME`）：

```bash
# Python vs Rust 全量差分：当前 21/21 PASS
python3 scripts/rust_parity.py --compare-report

# 单个夹具/功能对比
python3 scripts/rust_parity.py --fixtures tests/data/http2_deep.pcap \
  --features checkBox_10,checkBox_30,protocols.http2 --compare-report

# 重新生成性能报告（10/100 MB 抓包 + 64 MB 日志）
python3 scripts/bench_rust.py --sizes 10,100 --log-size-mb 64 \
  --out docs/RUST_PERFORMANCE.md
```

最近一次基准（Linux x86_64，24 线程，Python 3.14.10，tshark 5.0.1）：

| 输入 | 功能 | Python | Rust | 加速比 | 峰值 RSS（Py → Rust） | findings |
| --- | --- | ---: | ---: | ---: | --- | --- |
| 10 MB 抓包 | `checkBox_10,checkBox_30` | 2.73 s | 462 ms | **5.92x** | 406 MB → 161 MB | 210 = 210 |
| 100 MB 抓包 | `checkBox_10,checkBox_30` | 5.87 s | 1.56 s | **3.75x** | 311 MB → 318 MB | Python 0* / Rust 210 |
| 64 MB 日志 | `checkBox_61..64` | 1.6 min | 1.70 s | **58.1x** | 243 MB → 308 MB | 32 = 32 |

\* 100 MB 抓包上 Python `checkBox_10` 在 tshark 5.0.1 下分块 display filter 被拒，
日志记录“没有可分析的报文”并返回 0 findings；Rust 原生扫描正确返回 210 findings。

完整数据与复现方法见仓库中的
[`docs/RUST_PERFORMANCE.md`](https://github.com/fyfhcgch/Fnet/blob/master/docs/RUST_PERFORMANCE.md)
与 [`docs/RUST.md`](https://github.com/fyfhcgch/Fnet/blob/master/docs/RUST.md)。

## 已知差异与限制

- `POST /api/smb/decrypt` 尚未实现 SMB3 解密，会返回明确的 `ok: false` 错误。
- 自定义规则中依赖前后向断言或反向引用的 Python 正则在 Rust `regex` 引擎下会被跳过。
- `POST /api/config` 的更新对已构造 `JobManager`/`ToolBox` 持有的 tshark/缓存设置需
  重启生效。
- `/api/log` 带 `job` 参数时返回任务详情、增量日志与产出（Rust 扩展语义）；Python
  版忽略 `job` 参数。
- 非法 `success_regex` 的错误详情使用 Rust `regex` 引擎文案。
- 认证/协议深层处理器（Kerberos、WinRM、SSH、SNMP、Meterpreter、NTLM verify、
  SMB password）在现有夹具上多为空流量对齐，正向路径主要靠单元测试与合成样本覆盖。
- 上游 Python bug（未修改 Python，保留为有意差异）：`fnet/features/webshell.py`
  中 `JAVA_SERIAL_MAGIC` 未定义，Python `webshell.decrypt` 解密出非空明文时会抛
  `NameError`；Rust 版本可正常解密。
- 当前 CI 中 Rust job 会安装 tshark 并运行 `cargo test --workspace --locked`、release
  构建、CLI 冒烟与 Python-vs-Rust 差分冒烟；Python 全量测试 job 仍会运行。

## 常见问题

### 运行 `fnet-rs` 提示找不到静态资源或字典？

从仓库根目录运行（`./rust/target/release/fnet-rs ...`），或设置
`FNET_ASSETS=/path/to/Fnet/fnet/assets`。

### 需要 Python 环境吗？

不需要。`fnet-rs` 是独立二进制，只依赖 `tshark`（仅抓包功能）；只有
`scripts/rust_parity.py` / `scripts/bench_rust.py` 需要 Python 3.10+。

### 为什么同一个 100 MB 抓包 Python 和 Rust 结果数量不同？

见上方基准脚注：Python 侧受 tshark 5.0.1 大文件分块问题影响返回 0 findings，Rust
原生扫描返回 210 findings；小夹具上两者 findings 与报告日志行一致（21/21 PASS）。
