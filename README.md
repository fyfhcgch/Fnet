# Fnet

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-stable-orange.svg)](rust/Cargo.toml)
[![tshark](https://img.shields.io/badge/parsing-tshark-1f9cdb.svg)](https://www.wireshark.org/)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey.svg)](rust/Cargo.toml)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](https://github.com/fyfhcgch/Fnet/pulls)

Fnet 是一个面向 CTF 与流量取证的开源网络流量分析工具箱，使用 **Rust** 实现
（`rust/` Cargo workspace，二进制 `fnet`）。它把常见赛题里的“找 flag、找凭据、
解协议、还原文件”等操作集中到一个本地 WebUI 与命令行中。除了 pcap / pcapng 抓包，
也可以直接分析 `.log` / `.txt` / `.jsonl` / `.csv` 文本日志。

**English** — Fnet is a Rust CTF and network forensics toolkit (`fnet` in `rust/`):
point it at a pcap/pcapng or a plain-text log, tick the checks you need, and read
flags, credentials, reassembled files and decrypted traffic in a local WebUI or
from the CLI. Capture parsing is delegated to `tshark`, while logs are handled by
a built-in parser.

在线教程与功能介绍：<https://fyfhcgch.github.io/Fnet/>

## 快速开始

### 1. 安装系统依赖

- **Rust stable** 工具链（edition 2021，用于构建 `fnet`）
- **`tshark`**（Wireshark 命令行工具，抓包功能必需；纯文本日志分析不需要）

### 2. 构建并运行

```bash
git clone https://github.com/fyfhcgch/Fnet
cd Fnet
cd rust && cargo build --release && cd ..   # 产物：rust/target/release/fnet
./rust/target/release/fnet
```

请从仓库根目录运行（或设置 `FNET_ASSETS=$PWD/rust/assets`），以便找到 WebUI
静态页面、字典与默认配置。浏览器会自动打开 <http://127.0.0.1:8765>。下文示例把
`./rust/target/release/fnet` 简写为 `fnet`；也可以
`cargo install --path rust/crates/fnet-cli` 装进 `PATH`，或
`alias fnet=$PWD/rust/target/release/fnet`。常用参数：

```bash
fnet --no-browser                    # 不自动打开浏览器
fnet --port 9000                     # 换端口
fnet capture.pcapng                  # 启动并预选流量包
fnet access.log                      # 启动并预选文本日志
fnet capture.pcapng --features checkBox_10,http.extract
fnet --doctor                        # 检查 tshark / java / hashcat 等
fnet --doctor --json                 # 机器可读诊断结果
fnet --list-features                 # 列出 57 个功能与复选框编号
fnet --list-features --json          # 结构化功能列表（含 handler/category/default）
fnet --list-presets                  # 列出 6 个场景预设（Web/凭据/C2/工控/日志/全量）
fnet capture.pcapng --preset web     # 按场景预设勾选功能（可与 --features 并集）
```

WebUI 顶栏可切换中文 / English（菜单、设置、结果表、历史、批量、图表、提示与
可访问性标签均已翻译，抓包证据与报告正文保持中文）；大文件上传显示进度并可按
`Esc` 取消，分析过程中可在功能边界暂停/继续，也可在“任务历史”里对比两个任务
的结果。工具栏的“实时抓包”会枚举 `tshark -D` 的网卡，停止后可直接送入分析。
常用快捷键：`Ctrl/Cmd+Shift+P` 打开命令面板，`Ctrl+K` 聚焦功能搜索，`Ctrl+Enter` 开始分析，`?` 打开快捷键帮助，
`Esc` 关闭弹窗/取消拖拽；顶栏菜单、结果表头排序、时间线选桶/缩放/平移/框选与拓扑节点均支持键盘操作。
设置菜单的“存储与清理…”可查看并清理 tshark 缓存、已完成任务与未引用上传文件。
WebUI 响应统一带 `X-Content-Type-Options`、`Referrer-Policy`、`X-Frame-Options`、
`Permissions-Policy` 安全头；客户端支持时静态资源与 ≥1 KiB JSON API 自动 gzip 压缩
（`Vary: Accept-Encoding` 与按编码区分的 ETag，静态资源压缩结果有界缓存，流式/小响应/错误不压缩）；`/api/*` 与首页 `Cache-Control: no-store`，静态资源
使用 `no-cache` + ETag（未变更返回 304）。回环绑定仅接受
`localhost`/`127.0.0.1`/`[::1]` 的 Host，并拒绝跨站 Origin 的写请求，防止
DNS rebinding 读取首页 token 与 CSRF；非回环绑定或本机反代自定义域名可用
`allowed_hosts` 配置（逗号分隔，`*` 表示任意）。

### 3. 无界面分析

```bash
# 运行默认勾选的功能，日志直接打印到终端
fnet -C capture.pcapng

# 运行全部 57 个功能
fnet -C capture.pcapng --all

# 直接分析文本日志：默认选中 5 项日志功能，不需要 tshark
fnet -C /var/log/auth.log
fnet -C ceph.log --features checkBox_61,checkBox_64

# 多源日志交叉关联：docker/容器执行日志 + kube-apiserver 审计日志
fnet -C docker.log --features checkBox_65 \
  --param log_extra_paths=/var/log/kube-apiserver.log,/var/log/ceph.log

# 工控：Modbus 寄存器隐写检测（自动解码藏进寄存器写请求的 ASCII/flag）
fnet -C modbus_traffic.pcap --features checkBox_11

# SNMP：community 凭据、OID/值、SNMPv3 USM 用户与 Trap 目标
fnet -C snmp_traffic.pcap --features checkBox_67

# 只运行指定功能（复选框编号或 handler 均可）
fnet -C capture.pcapng --features checkBox_10,webshell.decrypt

# 传入功能参数
fnet -C capture.pcapng --features checkBox_37 \
  --param webshell_password=pass --param shiro_key=<base64>

# 机器可读输出（任务、findings、统计、产出）
fnet -C capture.pcapng --features checkBox_10 --json

# 可分片功能（关键字扫描）按帧区间并行分片；已知 WPA PSK / Kerberos 密钥时直接解密
fnet -C capture.pcapng --features checkBox_10 --shards 4
fnet -C wifi.pcap --features checkBox_18 --wpa-psk 'password'
fnet -C krb5.pcap --features checkBox_45 --keytab /etc/krb5.keytab

# 导入自定义正则/YARA 子集规则，命中写入 findings
fnet -C capture.pcapng --features checkBox_30 --rules rules.yar

# 继续已暂停/中断的任务，或对比两个任务的发现
fnet --resume <job-id>
fnet --compare <base-job-id> <target-job-id> --json
fnet --compare <base-job-id> <target-job-id> --compare-format markdown --compare-output diff.md

# MCP stdio 服务器：把功能列表/分析/findings/帧上下文/跟随流/报告/对比/续跑/历史/文本解码/统计/日志/产物/拓扑/标注暴露为 17 个 MCP 工具（JSON-RPC 2.0）
fnet --mcp
# 预载默认抓包或日志，analyze 工具可省略 pcap_path
fnet --mcp capture.pcapng

# PCAP-over-IP：监听 127.0.0.1:18000 接收 pcap 字节流，连接关闭后自动分析
fnet --pcap-over-ip 18000 --features checkBox_10
```

输入校验分三档：正常抓包或日志照常分析；扩展名/魔数合法但内容损坏的抓包会给出
`⚠ 输入警告` 并继续分析能读到的部分；完全不是抓包/日志的文件直接拒绝并以退出码 2
结束，不再把失败伪装成“分析成功”。

无界面分析、PCAP-over-IP 与 MCP server 三种命令行模式的详细说明见
[`docs/CLI.md`](docs/CLI.md)，架构、功能覆盖、已知差异见 [`docs/RUST.md`](docs/RUST.md)。

报告与导出文件写入 `~/.cache/fnet/jobs/<job-id>/`，终端会列出
`report.txt`、`report.md`、`report.html` 与结构化结果
`findings.json` / `findings.csv` 的路径。

tshark 字段提取默认启用磁盘缓存、内存查询缓存与超时重试，可通过 `config.ini`
的 `tshark_cache`、`tshark_retry`、`tshark_timeout`、`tshark_max_field_kb`、
`tshark_max_rows`、`tshark_max_concurrency`、`feature_parallelism`、
`maintenance_upload_grace_secs` 调整缓存、并发、上传清理宽限期与内存上限（并发设为 0 时自动取 `min(CPU, 8)`；进程内查询缓存上限 64 项 /
160 MiB，流重组缓存 8 项 / 192 MiB）。磁盘缓存默认上限 **512 MB / 14 天**，
超出后按最近最少使用自动淘汰，也可随时手动清理。WebUI 的 Host 白名单可用
`allowed_hosts` 配置（逗号分隔，`*` 任意；默认回环绑定仅允许
`localhost`/`127.0.0.1`/`[::1]`）。`POST /api/config`
更新会热生效到后续任务与 tshark 设置，无需重启：

```bash
fnet --clean-cache
```

## WebUI 界面

![Fnet WebUI：左侧场景预设与 57 个功能勾选面板，右侧分析日志、运行诊断与结果表格](docs/images/webui.webp)

| 区域       | 说明                                                                                                             |
| ---------- | ---------------------------------------------------------------------------------------------------------------- |
| 左侧功能栏 | 57 个功能按 14 个分类折叠展示，可全选/全不选；6 个场景预设（Web/凭据/C2/工控/日志/全量）一键替换勾选，最近使用快捷标签 |
| 顶部       | 全局功能搜索、命令面板（`Ctrl/Cmd+Shift+P`）、文件/统计/设置/工具/专项功能/帮助菜单、tshark 状态、中英文切换、五套主题切换 |
| 命令面板   | `Ctrl/Cmd+Shift+P`、顶栏按钮或帮助菜单打开；搜索并执行操作（含存储清理、TLS 上传、配置保存/重载、导入规则、分离/修复/ETL 等）、页面导航、6 个场景预设、主题/语言切换与全部 57 个功能；支持匹配高亮、↑↓/Home/End/PageUp/PageDown、最近使用分组与中英文 |
| 存储维护   | 设置菜单“存储与清理…”统计 tshark 缓存/任务目录/上传临时文件占用；可清理 tshark 缓存、已完成任务与未引用上传文件（保留任务引用、`.part` 与默认 600 秒宽限期内的最近修改文件，`maintenance_upload_grace_secs` 可调/0 关闭），三个区块可一键复制路径，活跃任务时禁用 tshark 清理，操作需二次确认 |
| 主区域     | 拖拽区提供内置示例抓包/日志一键体验；分析日志、分析结果、产出文件、批量队列、统计图表、任务历史、文本工具、关于 |
| 分析结果   | 凭据、哈希、flag、导出文件等汇总为表格：新增“时间”列、默认按时间倒序，支持类别/级别/标注状态筛选、搜索、分页、虚拟滚动、列显示/隐藏、批量复制、按帧号跳转与 CSV/JSON 导出；选中多条可批量标为已确认/误报/星标或清除标注 |
| 任务历史   | 保存历次分析记录，支持搜索、按功能/状态过滤与排序；可回看报告（复制/下载 HTML/Markdown）、一键重跑、对比 findings diff（支持互换基准/目标与新增/消失/共有筛选）或删除 |
| 文本工具   | 一键解码编码串（Base64/Hex/URL 等）之外，提供纯前端编码/哈希/JWT 工具：Base64、URL、Hex、ROT13、JSON 格式化/压缩、SHA-1/SHA-256 与 JWT 解码（Header/Payload/签名摘要，exp/iat/nbf 本地与 UTC 时间及状态）；JWT 可选签名校验支持 HS256/HS384/HS512（HMAC 密钥）与 RS256/RS384/RS512（SPKI/PKCS#1 PEM 公钥），密钥/公钥不落盘、不进入输出/复制/下载；支持载入 UTF-8 文件、下载结果、复制/交换/清空与中文错误提示 |
| 批量队列   | 一次拖入多个抓包或日志，按并发数排队执行，可暂停/继续、拖拽排序、逐包查看日志、取消并合并报告                        |
| 统计图表   | 流量时间线、协议分层、Top 会话与会话拓扑；日志任务同样可用（级别分层、Top 实体与「实体统计」维度卡片），时间线支持缩放/框选、键盘选桶与点击/Enter 下钻，下钻弹窗可复制文本或下载 CSV/JSON，图表可导出 SVG/PNG/CSV |
| 日志区     | 级别过滤、关键字过滤、分页窗口（每页最多 1000 行，加载更早/回到最新/新日志提示）、全量复制与导出、进度与取消；日志中的帧号可点击定位数据包；任务完成后显示可折叠「运行诊断」，按耗时降序列出每功能耗时/状态与总耗时，支持状态汇总、最慢功能高亮、复制诊断摘要与下载 JSON/CSV（RFC4180 + CRLF） |
| 产出区     | 任务结束后列出报告与导出文件，可单文件下载或打包下载；分析结果类文件（findings/log_*.csv 等）不出现在产出列表，详细发现在分析结果与统计图表查看 |
| 报告导出   | 自动生成 `report.txt` / `report.md` / `report.html`，可自选章节，HTML 可直接打印为 PDF；历史报告弹窗可复制或下载 HTML/Markdown |
| 快捷键帮助 | 帮助菜单或按 `?` 打开快捷键面板，分组列出全局、分析结果、时间线、文本工具与菜单/列表快捷键（含命令面板入口） |
| 配置导入导出 | 设置菜单可导出配置 JSON（含敏感信息警告）或导入 `config/paths/plugins` 分节配置，导入前预览并逐节保存 |

顶栏提供全局功能搜索，“最近使用”快捷入口显示在功能列表上方：搜索会匹配
功能名称、说明、分类与 handler，最近使用的复选框会保存在浏览器本地，便于
重复执行常用分析。侧栏“场景预设”条（Web 攻击排查、凭据与横向移动、C2 与远控、
工控与物联、日志审计、全量深度分析）可一键替换勾选；当前勾选与某预设完全一致时
高亮。没有样本时，拖拽区的内置示例可一键载入示例抓包（HTTP NTLM）或示例日志
（SSH 爆破与可疑命令）并按建议功能直接运行。

`Ctrl/Cmd+Shift+P`、顶栏命令按钮或帮助菜单可打开**命令面板**：聚合操作（含存储清理、
TLS keylog/私钥上传、保存/重载配置、导入规则、打开日志目录、分离/修复/ETL 等已有菜单动作）、
页面导航、6 个场景预设、主题/语言切换与全部 57 个功能，支持关键词评分搜索、
匹配片段安全高亮、↑↓/Home/End/PageUp/PageDown、Enter/Esc、最近使用独立分组（最多 5 条）
与结果上限提示；功能命令会展开对应分类、定位高亮并刷新计数，主题/语言命令显示当前状态。
设置菜单的**“存储与清理…”**会统计 tshark 缓存、任务目录与上传临时文件占用；
可清理 tshark 缓存（有活跃任务时禁用，后端在 queued/running 期间返回 409）、删除
已完成/失败/取消任务（保留 paused/queued/running，并同步清理历史与缓存）或清理
未被任何任务引用的上传文件（保留任务引用、`.part`、符号链接与默认 600 秒宽限期
内的最近修改文件；`[config] maintenance_upload_grace_secs` 可调，0 关闭，mtime
不可读/未来保守保留），均需二次确认；弹窗展示宽限期说明与受保护数量，并支持复制
三个目录路径；接口为 `GET /api/maintenance` 与 `POST /api/maintenance/clean`。

“文件”菜单里的“查看 HTML 报告 / 导出分析报告…”使用同一套报告渲染器：
任务详情、功能清单、关键发现、完整日志、产出文件与分析参数都可以单独勾选，
HTML 报告自带样式、无需联网，适合直接交付或打印成 PDF。

界面为响应式布局：窄屏自动堆叠（≤960px 抽屉侧栏、菜单不溢出），宽屏保持
双栏工作区；视觉上采用现代“石墨信号台”风格：中性石墨底、电光蓝主强调色、薄荷绿
成功色、毛玻璃顶栏、胶囊分段标签、卡片化工作区与等宽日志控制台，系统字体栈
不加载任何网络字体。提供暖夜、暖昼、浅樱、暮玫、莓紫五套高对比配色（关键文本
≥4.5:1、控件边框 ≥3:1），选择保存在配置与浏览器本地。弹窗/移动抽屉带焦点陷阱与焦点归还，
中英文界面覆盖完整，findings 大表使用虚拟滚动（1500 条仅渲染约 15 行 DOM）并
在切换标签页时保留筛选、页码、选择与滚动位置。

“分析结果”页把日志里值得汇总的内容（凭据、哈希、flag、Webshell/SQL 还原
结果、导出的文件等）整理成表格：可以按类别与级别筛选、搜索、点击表头排序
（新增“时间”列，默认按时间倒序）、分页浏览并调整每页条数、切换显示的列、
复制本页或选中行、按帧号跳转，也可导出 CSV；任务结束时相同数据也会写入输出
目录的 `findings.json` 与 `findings.csv`（在“分析结果”页查看，不占用“产出
文件”列表）。哈希类结果的详情弹窗还能一键调用 hashcat 破解：可指定字典、
加速档位、`-O`、`--force`、超时和附加参数，日志与密码实时回显，设置会持久化。

日志与分析结果中的“帧 N”是可点击按钮：弹窗会显示该帧的摘要、前后文帧和
`tshark -V` 解码详情，可跟随该帧所属的 TCP/UDP 流（ASCII / Raw 十六进制、
复制与下载），一键导出包含上下文的小 pcapng 片段，或在检测到 Wireshark 时
直接打开对应帧。

### 自定义规则

“设置 → 自定义规则…”或 `POST /api/rules` 可以导入规则文件，支持逐行正则与
YARA 子集（`strings`/`condition`、`any/all/N of them`、`$a and $b`）。命中
结果会写入 findings 的“自定义规则”类别（包含规则名、帧号、协议与片段），
并参与报告、CSV 导出与任务对比。规则文件路径保存在 `paths.rules_file`，
也可用 `--rules` 为单次任务临时覆盖。规则引擎支持前后向断言与反向引用
（通过 `fancy-regex` 兼容层，无法编译的规则会给出明确错误/跳过提示），同时保留
YARA 子集、逐行正则与 JSON 规则格式。

### 任务对比与断点续跑

`GET /api/compare?base=<id>&target=<id>` 会对比两个任务的 findings，返回
`added`/`removed`/`common` 与按类别统计；`format=csv|html|markdown` 可导出 RFC 4180 CSV、
带严格 CSP 的自包含 HTML 报告或 Markdown 摘要（默认 `json` 不变）。WebUI 的“对比两个任务”
与 `--compare` 使用同一实现，弹窗中可复制摘要、下载 CSV/HTML/Markdown，并支持互换基准/目标与全部/仅新增/仅消失/共有结果筛选。任务在功能边界保存 `completed` 与
`feature_status`，因此暂停后可以“继续”或 `--resume` 从断点恢复；`--shards N`
会按帧区间真正并行切分可分片功能（当前为 `text_scan.keyword_scan`，跨帧关联、
流重组与解密类处理器保持整包执行），合并结果保持全局帧号与 findings 一致，全局
`max_hits` 按原始命中计数合并，溢出结果流式回放。小夹具下多 tshark 进程启动
开销可能高于单分片。

### 性能基准

Rust 版基准见 [`docs/RUST_PERFORMANCE.md`](docs/RUST_PERFORMANCE.md)（Linux
x86_64，24 线程，tshark 5.0.1，独立 `FNET_HOME`、`tshark_cache=0`，3 次中位数）：

| 输入 | 功能 | 耗时 | 峰值 RSS | findings |
| --- | --- | ---: | ---: | ---: |
| 10 MB 抓包 | `checkBox_10` / `checkBox_10,checkBox_30` | 30 ms / 31 ms | 14 / 15 MB | 210 |
| 100 MB 抓包 | `checkBox_10` / `checkBox_10,checkBox_30` | 43 ms / 44 ms | 14 / 15 MB | 210 |
| 64 MB 日志 | `checkBox_61..64` / `checkBox_61..65` | 194 ms / 203 ms | 168 / 170 MB | 32 |

Rust 版对 `checkBox_10` 默认走原生流式 pcap 扫描（无法原生还原的协议自动回退
tshark，可信抓包跳过不必要的 tshark 探测），日志解析带缓存与并行解析；功能并行
调度（`feature_parallelism` / `tshark_max_concurrency`）、tshark 磁盘/内存/
进程查询缓存（字段元数据标识、协议层级/会话/导出对象缓存）、HTTP 查询合并与
派生、TCP 流重组缓存、WebUI findings/report/ZIP 流式与指纹缓存进一步降低多特征
与大响应耗时；`--all` 暖态与日志关联扫描在 H/J 波继续提速，L4 通过 tshark 磁盘
缓存流式解析、查询/流重组单飞与紧凑缓存把合成 10 MB `--all` 暖态从 371 ms /
620 MB 降到 231 ms / 302 MB（RSS -51%），冷态 RSS -47%；M2 的审计命令单遍扫描
把 64 MB 日志含关联 5 项从 498 ms 降到 271 ms（约 1.8x）；R 波日志/审计热点优化
（`memchr` 流式切行、字段单遍统计与审计扫描并行）把 64 MB 日志 4 项 / 含关联 5 项
进一步降到 193 ms / 206 ms（-9.1% / -24.7%，9 次中位数）；T 波日志内存优化
（`FieldMap` 紧凑存储、`norm_key` 零分配复用与 summary 单趟在线聚合）把 64 MB 日志
4 项 / 含关联 5 项降到 194 ms / 203 ms，峰值 RSS 187 MB → 168 / 170 MB
（-10.1% / -8.9%）；W 波为每个功能记录 `feature_timings`（毫秒）写入 job JSON，
并在 WebUI「运行诊断」按耗时降序展示，便于定位慢功能；X 波冷启动跳过 `tshark -G fields`
字段表预加载（非法字段按需识别并缓存），`http_ntlm.pcap --preset web` 冷启动
560→228 ms（2.46x）、单 `checkBox_10` 464→88 ms（5.27x）、暖态 57→26 ms；Y 波在小抓包（≤8MiB）重叠协议探测与字段/导出查询、预剔除旧 NTLM 字段、
HTTP 超集同时派生 request/response 并并发 SQL 请求响应，`--preset web` 冷启动
246→190 ms（PM 复测 219→167 ms）、`checkBox_39` 201→81 ms、SQL 26/46 210→91 ms、
`checkBox_32` 147→85 ms；Z 波让 probe 判缺协议时立即终止 speculative tshark 且不写缓存，
并对无明文 web 标记的小抓包 web/ntlm/smb 查询改用 probe-first 串行：冷
`http_ntlm --preset web` 相对 pre-Y3 262→181 ms（-30.9%，Y3 基线噪声内），
DNS/TLS 缺协议回退恢复基线（dns 91→77 ms、tls 111→95 ms，tshark 调用 3/4→1/2）；
同时为「运行诊断」增加复制摘要、JSON/CSV 导出与最慢高亮，维护弹窗增加上传清理
600 秒宽限期与三个目录的复制路径。完整数据与 C/H/J/L/M/R/T/W/X/Y/Z 波前后对比见
[`docs/RUST_PERFORMANCE.md`](docs/RUST_PERFORMANCE.md)，说明见
[`docs/RUST.md`](docs/RUST.md)。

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

用 `fnet --doctor` 查看本机检测结果；缺失的可选工具只会让对应功能降级，
不影响其它分析。

## 功能一览

`fnet` 覆盖全部 **57 个复选框功能**、9 个 `protocols.*` 协议处理器与 7 个额外
处理器（共 73 个已注册 handler）。完整列表与每个功能的输入/输出、依赖见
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
  可还原共享、DFS、命名管道与文件内容，并支持用密码、NT 哈希或会话密钥解密
  SMB3 加密流量（WebUI 对话框自动填入线索，或 `POST /api/smb/decrypt`）。
- **Web 安全**：SQL 注入（含盲注时间/布尔与 `sql_post_only` 仅 POST 过滤）、Webshell 明文与哥斯拉/冰蝎 3.x/4.x/蚁剑/菜刀/天蝎解密（规则表驱动、请求响应配对、内存马与命令输出还原）、Shiro `rememberMe`（CBC/ECB/GCM）。
- **认证 / C2**：NTLM 哈希、Kerberos 票据、WinRM、Cobalt Strike Beacon。
- **工控 / 无线**：Modbus（含写操作统计与**寄存器隐蔽通道检测**——连续寄存器值按大端/小端/低字节拼接出 ASCII 即自动解码并提取 flag）、S7comm、IEC 60870-5-104、MQTT、MMS、OMRON FINS、GOOSE，以及 Wi-Fi EAPOL/PMKID/WPA3/SAE 与 hashcat 22000 命令。
- **其它**：TLS/QUIC 解密（keylog、带口令私钥与证书匹配、证书链/KeyUpdate、解密后的 HTTP/2/gRPC/WebSocket/HTTP3 与凭据文件提取）、RDP、USB 键盘/鼠标、文件分离、EV3/SCSI/IPID 等。

## 项目结构

```
Fnet/
├── rust/                  Rust 实现（Cargo workspace，fnet）
│   ├── crates/fnet-core/      配置/注册表/findings/报告/tshark/pcap/日志/任务/规则
│   ├── crates/fnet-features/  57 个复选框功能 + protocols.* + 额外处理器
│   ├── crates/fnet-web/       axum WebUI API、MCP stdio、PCAP-over-IP、实时抓包
│   ├── crates/fnet-cli/       fnet 二进制
│   ├── crates/fnet-bench/     原生 pcap 读取/扫描/日志/解码微基准
│   ├── assets/                字典、Shiro 密钥、图标、默认配置
│   └── webui/static/          WebUI 单页前端（app.js / style.css / index.html）
├── docs/                  架构、功能、WebUI、安全、Rust 与发布说明
├── manual/                GitHub Pages 用户教程源文件
├── tests/data/            样例抓包与日志夹具（Rust 测试使用）
└── 安装/构建见 README 与 manual/install.md
```

## 开发与测试

```bash
cd rust
cargo test --workspace --locked   # 787 项单元/集成/契约/快照测试
cargo build --release --workspace --locked  # 产物：rust/target/release/fnet
cd ..
node --check rust/webui/static/app.js
```

Rust 测试共 787 项：核心基础设施 208 项（单元 195 + 解析器健壮性 9 + 管道安全 4）、
功能处理器与协议/加解密单元测试 334 项 + 日志健壮性 2 项、快照/样例断言 13 项
（oracle 3、shards 6、w1f 4）、WebUI 178 项（单元 76 + API 契约 13 + MCP 契约 13 +
压缩契约 9 + 跟随流契约 2 + Host/Origin 3 + 管道安全 3 + 响应加固 3 + 静态契约 56）、CLI 49 项
（单元 26 + 契约 20 + smoke 2 + shards 1）、fnet-bench 3 项。CI 在 ubuntu-24.04 上安装 `tshark` 后
先执行 `node --check rust/webui/static/app.js`，再运行 `cargo test --workspace --locked`、release 构建与 CLI 冒烟（含 `--list-presets`）；macOS arm64 与
Windows x86_64 runner 做 release 构建与 CLI 冒烟；Docker job 构建并冒烟镜像。
标签 `v*` 或手动触发 `Release` workflow 会为 Linux x86_64、macOS x86_64/aarch64、
Windows x86_64 打包二进制 + 资源并上传 GitHub Release（含 SHA256）。GitHub Pages
站点由 `master` 根目录的 `index.md`、`manual/` 与 `_config.yml` 构建。

## 许可证

本项目以 [Apache License 2.0](LICENSE) 发布。Fnet 的名称、图标与代码均为
独立实现；第三方商标与素材归各自权利人所有。
