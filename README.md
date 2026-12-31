# Fnet

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-stable-orange.svg)](rust/Cargo.toml)
[![Python 3.10+ (oracle)](https://img.shields.io/badge/python-3.10%2B%20oracle-3776AB.svg)](pyproject.toml)
[![tshark](https://img.shields.io/badge/parsing-tshark-1f9cdb.svg)](https://www.wireshark.org/)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey.svg)](pyproject.toml)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](https://github.com/fyfhcgch/Fnet/pulls)

Fnet 是一个面向 CTF 与流量取证的开源网络流量分析工具箱，主实现为 **Rust 重写版
`fnet-rs`**（`rust/` Cargo workspace）：把常见赛题里的“找 flag、找凭据、解协议、
还原文件”等操作集中到一个本地 WebUI 与命令行中。除了 pcap / pcapng 抓包，也可以
直接分析 `.log` / `.txt` / `.jsonl` / `.csv` 文本日志。

原有 Python 实现（`fnet/`）保留为差分测试 oracle 与兼容参考，CLI 契约、WebUI 页面
与输出目录与 Rust 版一致；日常使用推荐 Rust 版（57 个功能全覆盖，10 MB 抓包约
5.9x、64 MB 日志 4 项功能约 58x）。

**English** — Fnet is a Rust-rewritten CTF and network forensics toolkit (`fnet-rs`
in `rust/`): point it at a pcap/pcapng or a plain-text log, tick the checks you need,
and read flags, credentials, reassembled files and decrypted traffic in a local
WebUI or from the CLI. Capture parsing is delegated to `tshark`, while logs are
handled by a built-in parser. The original Python implementation stays in `fnet/`
as the parity-testing oracle.

在线教程与功能介绍：<https://fyfhcgch.github.io/Fnet/>

## 快速开始

### 1. 安装系统依赖

- **Rust stable** 工具链（edition 2021，用于构建 `fnet-rs`）
- **`tshark`**（Wireshark 命令行工具，抓包功能必需；纯文本日志分析不需要）
- Python 3.10+ 仅在运行 Python 版或差分测试脚本时需要，运行 `fnet-rs` 本身不需要

### 2. 构建并运行 Rust 版（推荐）

```bash
git clone https://github.com/fyfhcgch/Fnet
cd Fnet
cd rust && cargo build --release && cd ..   # 产物：rust/target/release/fnet-rs
./rust/target/release/fnet-rs
```

请从仓库根目录运行（或设置 `FNET_ASSETS=$PWD/fnet/assets`），以便找到 WebUI 静态
页面、字典与默认配置。浏览器会自动打开 <http://127.0.0.1:8765>。下文示例把
`./rust/target/release/fnet-rs` 简写为 `fnet-rs`；也可以
`cargo install --path rust/crates/fnet-cli` 装进 `PATH`，或
`alias fnet-rs=$PWD/rust/target/release/fnet-rs`。常用参数：

```bash
fnet-rs --no-browser                    # 不自动打开浏览器
fnet-rs --port 9000                     # 换端口
fnet-rs capture.pcapng                  # 启动并预选流量包
fnet-rs access.log                      # 启动并预选文本日志
fnet-rs capture.pcapng --features checkBox_10,http.extract
fnet-rs --doctor                        # 检查 tshark / java / hashcat 等
fnet-rs --list-features                 # 列出 57 个功能与复选框编号
```

WebUI 顶栏可切换中文 / English；大文件上传显示进度并可按 `Esc` 取消，
分析过程中可在功能边界暂停/继续，也可在“任务历史”里对比两个任务的结果。
工具栏的“实时抓包”会枚举 `tshark -D` 的网卡，停止后可直接送入分析。

### 3. 无界面分析

```bash
# 运行默认勾选的功能，日志直接打印到终端
fnet-rs -C capture.pcapng

# 运行全部 57 个功能
fnet-rs -C capture.pcapng --all

# 直接分析文本日志：默认选中 5 项日志功能，不需要 tshark
fnet-rs -C /var/log/auth.log
fnet-rs -C ceph.log --features checkBox_61,checkBox_64

# 多源日志交叉关联：docker/容器执行日志 + kube-apiserver 审计日志
fnet-rs -C docker.log --features checkBox_65 \
  --param log_extra_paths=/var/log/kube-apiserver.log,/var/log/ceph.log

# 工控：Modbus 寄存器隐写检测（自动解码藏进寄存器写请求的 ASCII/flag）
fnet-rs -C modbus_traffic.pcap --features checkBox_11

# SNMP：community 凭据、OID/值、SNMPv3 USM 用户与 Trap 目标
fnet-rs -C snmp_traffic.pcap --features checkBox_67

# 只运行指定功能（复选框编号或 handler 均可）
fnet-rs -C capture.pcapng --features checkBox_10,webshell.decrypt

# 传入功能参数
fnet-rs -C capture.pcapng --features checkBox_37 \
  --param webshell_password=pass --param shiro_key=<base64>

# 机器可读输出（任务、findings、统计、产出）
fnet-rs -C capture.pcapng --features checkBox_10 --json

# 无状态功能按帧区间分片；已知 WPA PSK / Kerberos 密钥时直接解密
fnet-rs -C capture.pcapng --features checkBox_10 --shards 4
fnet-rs -C wifi.pcap --features checkBox_18 --wpa-psk 'password'
fnet-rs -C krb5.pcap --features checkBox_45 --keytab /etc/krb5.keytab

# 导入自定义正则/YARA 子集规则，命中写入 findings
fnet-rs -C capture.pcapng --features checkBox_30 --rules rules.yar

# 继续已暂停/中断的任务，或对比两个任务的发现
fnet-rs --resume <job-id>
fnet-rs --compare <base-job-id> <target-job-id> --json

# MCP stdio 服务器：把功能列表/分析/findings/帧上下文/报告/对比/续跑/历史暴露为 MCP 工具（JSON-RPC 2.0）
fnet-rs --mcp
# 预载默认抓包或日志，analyze 工具可省略 pcap_path
fnet-rs --mcp capture.pcapng

# PCAP-over-IP：监听 127.0.0.1:18000 接收 pcap 字节流，连接关闭后自动分析
fnet-rs --pcap-over-ip 18000 --features checkBox_10
```

输入校验分三档：正常抓包或日志照常分析；扩展名/魔数合法但内容损坏的抓包会给出
`⚠ 输入警告` 并继续分析能读到的部分；完全不是抓包/日志的文件直接拒绝并以退出码 2
结束，不再把失败伪装成“分析成功”。

无界面分析、PCAP-over-IP 与 MCP server 三种命令行模式的详细说明见
[`docs/CLI.md`](docs/CLI.md)，Rust 版的构建、覆盖范围、差分测试与已知差异见
[`docs/RUST.md`](docs/RUST.md)。

### 4. Python 版本（保留，差分 oracle）

`fnet/` 保留为 Python 3.10+ 标准库实现，与 `fnet-rs` 共用同一套参数与输出契约，
用于差分测试与兼容参考：

```bash
python3 -m fnet
# 或安装成命令（PyPI 发行名为 fnet-ctf，安装后是 fnet 命令）
pipx install fnet-ctf
```

Python 版与 `fnet-rs` 的等价写法是把 `fnet-rs` 换成 `python3 -m fnet`；两者的
findings、报告日志行与产出文件由 `scripts/rust_parity.py` 持续对齐（当前 21/21 PASS）。

报告与导出文件写入 `~/.cache/fnet/jobs/<job-id>/`，终端会列出
`report.txt`、`report.md`、`report.html` 与结构化结果
`findings.json` / `findings.csv` 的路径。

tshark 字段提取默认启用磁盘缓存与超时重试，可通过 `config.ini` 的
`tshark_cache`、`tshark_retry`、`tshark_timeout`、`tshark_max_field_kb`、
`tshark_max_rows` 调整缓存与内存上限。磁盘缓存默认上限 **512 MB / 14 天**，
超出后按最近最少使用自动淘汰，也可随时手动清理：

```bash
fnet-rs --clean-cache
```

## WebUI 界面

![Fnet WebUI：左侧 57 个功能的勾选面板，右侧分析结果表格与统计图表](docs/images/webui.webp)

`fnet-rs` 与 Python 版共用同一套 WebUI 静态页面与 `/api/*` 契约：

| 区域       | 说明                                                                                                             |
| ---------- | ---------------------------------------------------------------------------------------------------------------- |
| 左侧功能栏 | 57 个功能按 14 个分类折叠展示，可全选/全不选                                                                 |
| 顶部       | 全局功能搜索、文件/统计/设置/工具菜单、tshark 状态、语言切换、主题切换                                           |
| 主区域     | 分析日志、分析结果、产出文件、批量队列、统计图表、任务历史、文本工具、关于                                        |
| 分析结果   | 凭据、哈希、flag、导出文件等汇总为表格：新增“时间”列、默认按时间倒序，支持筛选、搜索、分页、列显示/隐藏、批量复制、按帧号跳转与 CSV 导出 |
| 任务历史   | 保存历次分析记录，可回看报告、一键重跑、对比两个任务的 findings diff 或删除                                      |
| 批量队列   | 一次拖入多个抓包或日志，按并发数排队执行，可暂停/继续、拖拽排序、逐包查看日志、取消并合并报告                        |
| 统计图表   | 流量时间线、协议分层、Top 会话与会话拓扑；日志任务同样可用（级别分层、Top 实体与「实体统计」维度卡片），时间线支持缩放/框选与点击下钻，图表可导出 SVG/PNG |
| 日志区     | 级别过滤、关键字过滤、复制、导出、进度与取消；日志中的帧号可点击定位数据包                                       |
| 产出区     | 任务结束后列出报告与导出文件，可单文件下载或打包下载；分析结果类文件（findings/log_*.csv 等）不出现在产出列表，详细发现在分析结果与统计图表查看 |
| 报告导出   | 自动生成 `report.txt` / `report.md` / `report.html`，可自选章节，HTML 可直接打印为 PDF                           |

顶栏提供全局功能搜索，“最近使用”快捷入口显示在功能列表上方：搜索会匹配
功能名称、说明、分类与 handler，最近使用的复选框会保存在浏览器本地，便于
重复执行常用分析。

“文件”菜单里的“查看 HTML 报告 / 导出分析报告…”使用同一套报告渲染器：
任务详情、功能清单、关键发现、完整日志、产出文件与分析参数都可以单独勾选，
HTML 报告自带样式、无需联网，适合直接交付或打印成 PDF。

界面为响应式布局：窄屏自动堆叠，宽屏保持双栏工作区；视觉上采用暖中性色加
陶土红强调色（参考 EBCTFCodeBox 的 Material 3 取向），提供暖夜、暖昼、浅樱、
暮玫、莓紫五套配色，选择会保存在浏览器本地。

“分析结果”页把日志里值得汇总的内容（凭据、哈希、flag、Webshell/SQL 还原
结果、导出的文件等）整理成表格：可以按类别与级别筛选、搜索、点击表头排序
（新增“时间”列，默认按时间倒序）、分页浏览并调整每页条数、切换显示的列、
复制本页或选中行、按帧号跳转，也可导出 CSV；任务结束时相同数据也会写入输出
目录的 `findings.json` 与 `findings.csv`（在“分析结果”页查看，不占用“产出
文件”列表）。哈希类结果的详情弹窗还能一键调用 hashcat 破解：可指定字典、
加速档位、`-O`、`--force`、超时和附加参数，日志与密码实时回显，设置会持久化。

日志与分析结果中的“帧 N”是可点击按钮：弹窗会显示该帧的摘要、前后文帧和
`tshark -V` 解码详情，可一键导出包含上下文的小 pcapng 片段，或在检测到
Wireshark 时直接打开对应帧。

### 自定义规则

“设置 → 自定义规则…”或 `POST /api/rules` 可以导入规则文件，支持逐行正则与
YARA 子集（`strings`/`condition`、`any/all/N of them`、`$a and $b`）。命中
结果会写入 findings 的“自定义规则”类别（包含规则名、帧号、协议与片段），
并参与报告、CSV 导出与任务对比。规则文件路径保存在 `paths.rules_file`，
也可用 `--rules` 为单次任务临时覆盖。

### 任务对比与断点续跑

`GET /api/compare?base=<id>&target=<id>` 会对比两个任务的 findings，返回
`added`/`removed`/`common` 与按类别统计；WebUI 的“对比两个任务”与
`--compare` 使用同一实现。任务在功能边界保存 `completed` 与
`feature_status`，因此暂停后可以“继续”或 `--resume` 从断点恢复；无状态
功能还能用 `--shards N` 按帧区间并行分析（Rust 版当前记录分片日志但尚未
真正按帧切分，findings 与单分片一致）。

### 性能基准

Rust 版基准由 `scripts/bench_rust.py` 生成并写入
[`docs/RUST_PERFORMANCE.md`](docs/RUST_PERFORMANCE.md)：

| 输入 | 功能 | Python | Rust | 加速比 | 峰值 RSS（Py → Rust） |
| --- | --- | ---: | ---: | ---: | --- |
| 10 MB 抓包 | `checkBox_10,checkBox_30` | 2.73 s | 462 ms | **5.92x** | 406 MB → 161 MB |
| 100 MB 抓包 | `checkBox_10,checkBox_30` | 5.87 s | 1.56 s | **3.75x** | 311 MB → 318 MB |
| 64 MB 日志 | `checkBox_61..64` | 1.6 min | 1.70 s | **58.1x** | 243 MB → 308 MB |

10 MB 与 64 MB 日志的 findings 与 Python 版完全一致；100 MB 抓包上 Python
`checkBox_10` 受 tshark 5.0.1 大文件分块问题影响返回 0 findings，Rust 原生流式
扫描返回 210 findings。重新生成与差分验证：

```bash
python3 scripts/rust_parity.py --compare-report          # 21/21 PASS
python3 scripts/bench_rust.py --sizes 10,100 --log-size-mb 64 \
    --out docs/RUST_PERFORMANCE.md
```

Python 版的历史基准见 [`docs/PERFORMANCE.md`](docs/PERFORMANCE.md)（由
`scripts/bench.py --sizes 10,100,1000 --features default` 生成）。Rust 版覆盖
范围、已知差异与 CI 说明见 [`docs/RUST.md`](docs/RUST.md)。

## 外部工具

| 工具                   | 用途                             | 是否必需 |
| ---------------------- | -------------------------------- | -------- |
| `tshark`               | 抓包协议解析与字段提取           | 抓包必需 |
| `java`                 | 反编译、部分 Webshell/序列化分析 | 可选     |
| `hashcat` / `john`     | 哈希爆破                         | 可选     |
| `foremost` / `binwalk` | 文件分离                         | 可选     |
| `aircrack-ng`          | Wi-Fi 握手包处理                 | 可选     |
| `hcxtools`             | 生成 16800/22000 等哈希格式      | 可选     |
| `pcapfix`              | 修复损坏的 pcap                  | 可选     |
| `etl2pcapng`           | Windows ETL 转 pcapng            | 可选     |
| `pyrdp-player`         | RDP 会话回放                     | 可选     |

用 `fnet-rs --doctor`（或 `python3 -m fnet --doctor`）查看本机检测结果；缺失的
可选工具只会让对应功能降级，不影响其它分析。

## 功能一览

Rust 版 `fnet-rs` 已覆盖全部 **57 个复选框功能**、9 个 `protocols.*` 协议处理器与
7 个额外处理器（共 73 个已注册 handler）。完整列表与每个功能的输入/输出、依赖见
[`docs/FEATURES.md`](docs/FEATURES.md)。分类概览：

- **文本 / HTTP**：关键字与编码识别、深度 flag 扫描（重组流/导出文件/二进制载荷，带来源与置信度）、HTTP 请求响应提取、登录凭据、Basic 认证。
- **日志分析**：直接读取 `.log`/`.txt`/`.jsonl`/`.csv`，识别 Ceph、syslog、sshd、Apache 与通用 KV 格式；输出概览时间线、实体失败率、异常突增与 IOC/敏感信息，不依赖 `tshark`。另有**跨源日志关联**：识别容器/主机高危执行命令（下载即执行、管道 shell、base64 解码、反弹 shell、容器逃逸），并按时间窗口与其它日志的成功记录对齐，给出“执行侧 IP ↔ 关联侧 IP”的关联对。
- **会话 / 协议**：TCP/UDP 会话、DNS、ICMP、ARP、FTP、SMTP、Telnet、MySQL；DNS/ICMP/TCP/UDP 统一检测长度与时序隐蔽信道（载荷长度或包间隔承载数据，隧道重组另行处理）；
  **端口扫描与主机行为画像**按“源 → 目标”识别 SYN 半开、SYN 部分开放、全连接与批量端口探测，
  统计不同目的端口数、开放/拒绝端口、探测速率与「高/中」置信度，开放端口取反向 SYN+ACK 的
  源端口并标注服务名，结果落盘 `scan_summary.tsv`；
  额外支持 Redis、MongoDB、PostgreSQL、LDAP、SMB2/3、WebSocket 与 HTTP/2。
  Redis/MongoDB/PostgreSQL 会先做 TCP 流重组，再解析 RESP3、OP_MSG/SCRAM/GridFS、
  扩展查询/COPY 等深层协议内容；HTTP/2 内置 HPACK 与 DATA 正文还原，SMB2/3
  可还原共享、DFS、命名管道与文件内容。
- **Web 安全**：SQL 注入（含盲注时间/布尔）、Webshell 明文与哥斯拉/冰蝎 3.x/4.x/蚁剑/菜刀/天蝎解密（规则表驱动、请求响应配对、内存马与命令输出还原）、Shiro `rememberMe`（CBC/ECB/GCM）。
- **认证 / C2**：NTLM 哈希、Kerberos 票据、WinRM、Cobalt Strike Beacon。
- **工控 / 无线**：Modbus（含写操作统计与**寄存器隐蔽通道检测**——连续寄存器值按大端/小端/低字节拼接出 ASCII 即自动解码并提取 flag）、S7comm、IEC 60870-5-104、MQTT、MMS、OMRON FINS、GOOSE，以及 Wi-Fi EAPOL/PMKID/WPA3/SAE 与 hashcat 22000 命令。
- **其它**：TLS/QUIC 解密（keylog、带口令私钥与证书匹配、证书链/KeyUpdate、解密后的 HTTP/2/gRPC/WebSocket/HTTP3 与凭据文件提取）、RDP、USB 键盘/鼠标、文件分离、EV3/SCSI/IPID 等。

## 项目结构

```
Fnet/
├── rust/                  Rust 主实现（Cargo workspace，fnet-rs）
│   ├── crates/fnet-core/      配置/注册表/findings/报告/tshark/pcap/日志/任务/规则
│   ├── crates/fnet-features/  57 个复选框功能 + protocols.* + 额外处理器
│   ├── crates/fnet-web/       axum WebUI API、MCP stdio、PCAP-over-IP、实时抓包
│   ├── crates/fnet-cli/       fnet-rs 二进制（对齐 Python CLI 契约）
│   └── crates/fnet-bench/     原生 pcap 读取/解码微基准
├── fnet/                  Python 实现（保留为差分 oracle 与兼容参考）
│   ├── __main__.py        python -m fnet
│   ├── cli.py             参数解析、无界面运行、启动 WebUI
│   ├── app.py             对象图组装（WebUI/CLI/测试共用）
│   ├── jobs.py            后台任务、进度、取消、断点/分片、对比、报告与导出
│   ├── live.py            tshark 实时抓包控制器
│   ├── findings.py        结构化结果（类别、级别、筛选、CSV）
│   ├── report.py          纯文本/Markdown/HTML 报告渲染与章节选择
│   ├── config.py          config.ini 读写与默认值
│   ├── features/          57 个分析功能（按主题拆分）
│   ├── tools/runner.py    外部工具发现与 tshark 封装
│   ├── utils/             编解码、AES/RC4/MD4/RSA、pcap、TCP 流重组、
│   │                      MySQL/Kerberos/邮件/隧道/WPA/规则/日志解析
│   ├── webui/             HTTP 服务与静态页面（Rust 版复用同一静态前端）
│   └── assets/            字典、Shiro 密钥、图标、默认配置
├── docs/                  架构、功能、WebUI、安全说明、Rust 差分与基准
├── scripts/               样例抓包生成、性能基准、Rust 差分/基准脚本
├── tests/                 单元测试、API 冒烟测试与样例 pcap
└── packaging/             Linux 桌面入口与安装脚本；install.ps1 为 Windows 一键安装
```

## 开发与测试

Rust 主实现（在仓库根目录执行）：

```bash
cd rust && cargo test --workspace && cargo build --release && cd ..
python3 scripts/rust_parity.py --compare-report          # Python vs Rust 差分：21/21 PASS
python3 scripts/bench_rust.py --sizes 10,100 --log-size-mb 64 \
    --out docs/RUST_PERFORMANCE.md
```

Rust 测试覆盖核心基础设施（82 项）、功能处理器与协议/加解密单元测试（254 项）、
Python oracle 快照（7 项）、WebUI API/MCP（19 项）与 CLI（3 项），共 365 项；CI 的
`Rust workspace` job 在 ubuntu-24.04 上安装 `tshark` 后运行 `cargo test --workspace
--locked`、release 构建、CLI 冒烟与 Python-vs-Rust 差分冒烟。

Python 实现保留为差分 oracle，仍会运行完整的 Python 回归测试：

```bash
python3 -m pip install -e '.[samples]'   # 安装测试所需的 scapy
python3 scripts/make_samples.py          # 生成 tests/data/*.pcap
python3 -m unittest discover -s tests -v
node --check fnet/webui/static/app.js    # 前端语法检查
```

`tests/test_hygiene.py` 是仓库级门禁：版本号三方同步、`fnet/` 顶层禁止第三方 import、
可选依赖必须惰性导入且带回退、全模块导入冒烟，以及 README / `docs/FEATURES.md` /
首页与 `manual/features.md` 的功能计数必须与 `FEATURES` 一致。CI 在 Python
3.10–3.13 上安装 `tshark` 后运行 Python 全量测试，另有 Windows smoke 与 Docker
构建 job；Docker 镜像与 Compose 文件位于仓库根目录。

## 许可证

本项目以 [Apache License 2.0](LICENSE) 发布。Fnet 的名称、图标与代码均为
独立实现；第三方商标与素材归各自权利人所有。
