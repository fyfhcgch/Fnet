# Rust 性能基准

本页记录 `fnet` 在合成输入上的实测耗时与峰值 RSS，以及 C/H/J/L/M/R/T/W/X/Y 波性能优化的前后对比。

## 运行环境

| 项目 | 值 |
| --- | --- |
| fnet | 2.21.3 |
| platform | Linux-7.3.9-zen1-1-zen-x86_64-with-glibc2.44 |
| cpu_count | 24 |
| tshark | TShark (Wireshark) 5.0.1 |
| 构建 | `cargo build --release --workspace --locked`（LTO thin，codegen-units=1） |
| 测量时间 | 2027-01-01 |

## 方法

- 合成抓包为 1200 字节 UDP 包（含 DNS、明文与二进制载荷）；合成日志为确定性
  auth/ceph 风格文本日志。测试夹具：10 MB / 100 MB 抓包与 64 MB 日志。
- 每次测量在独立子进程与独立 `FNET_HOME` 中运行 release 版 `fnet`，
  `config.ini` 写入 `tshark_cache = 0`（关闭磁盘缓存，仍启用进程内缓存）。
- 计时为整个 CLI 调用的墙钟时间（含 tshark 解析、报告与结果落盘）；峰值 RSS 取
  `getrusage(RUSAGE_CHILDREN)` 的 `ru_maxrss`；每个场景取 3 次运行的中位数。
- 同一台机器重复运行会有波动；不同批次的基线（迁移阶段 vs C 波各 PR）不完全相同，
  下表分别标注。

## 最终基准（合并全部 H/I/J/K/L/M/R/T 波后，master 实测）

| 输入 | 大小 | 功能 | 中位耗时 | 峰值 RSS | findings |
| --- | ---: | --- | ---: | ---: | ---: |
| `bench-10mb.pcap` | 10 MB | `checkBox_10` | 30 ms | 14 MB | 210 |
| `bench-10mb.pcap` | 10 MB | `checkBox_10,checkBox_30` | 31 ms | 15 MB | 210 |
| `bench-100mb.pcap` | 100 MB | `checkBox_10` | 43 ms | 14 MB | 210 |
| `bench-100mb.pcap` | 100 MB | `checkBox_10,checkBox_30` | 44 ms | 15 MB | 210 |
| `bench-64mb.log` | 64 MB | `checkBox_61..64` | 194 ms | 168 MB | 32 |
| `bench-64mb.log` | 64 MB | `checkBox_61..65`（含日志关联） | 203 ms | 170 MB | 32 |

日志两行为 T 波 T1（#73）复测（base=`76af4510` / opt=`6ff3093c`，交替 9 次中位数；
base 为 198.0 ms / 204.7 ms、RSS 187 MB，opt 为 193.6 ms / 203.0 ms、RSS 168.4 /
170.3 MB）；其余行为同机 3 次中位数。`checkBox_10` 10 MB / 100 MB、组合与 10 MB
`--all` 暖态在 R1b/T1 复测中无回退。

`--all` 暖态/冷态复测（同机最终 master，3 次中位）：`http_ntlm.pcap` 702 ms 冷 /
61 ms 暖（35 findings）、`dns_arp_icmp.pcap` 576 ms 冷 / 58 ms 暖（20 findings）、
合成 10 MB `synth10.pcap` 4.31 s 冷 / 602 ms 暖（520 findings）。

L4 暖态内存/耗时优化（#43，同机 wait4 `ru_maxrss` 含 tshark/capinfos 子进程峰值，
3 次中位，独立 `FNET_HOME`、tshark 磁盘缓存开启）：

| 抓包 | 模式 | 优化前耗时 / RSS | 优化后耗时 / RSS | 耗时变化 | RSS 变化 | findings / tshark 调用 |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `http_ntlm.pcap` | 冷 | 704.8 ms / 153 MB | 661.6 ms / 155 MB | -6.1% | +1.0% | 35 / 15→15 |
| `http_ntlm.pcap` | 暖 | 65.5 ms / 49 MB | 65.8 ms / 49 MB | +0.5% | +0.1% | 35 / 0→0 |
| 合成 10 MB `synth10.pcap` | 冷 | 4324 ms / 635 MB | 4054 ms / 337 MB | -6.3% | **-46.9%** | 543 / 23→23 |
| 合成 10 MB `synth10.pcap` | 暖 | 370.6 ms / 620 MB | 230.8 ms / 302 MB | **-37.7%** | **-51.3%** | 543 / 0→0 |
| 10 MB `bench-10mb.pcap` | 冷 | 1083.9 ms / 167 MB | 1010.2 ms / 168 MB | -6.8% | +0.3% | 214 / 7→7 |
| 10 MB `bench-10mb.pcap` | 暖 | 230.4 ms / 163 MB | 196.3 ms / 163 MB | -14.8% | -0.2% | 214 / 0→0 |

18 次 cold/warm 运行对比：`http_ntlm`、`synth10` 全部一致；`bench-10mb` 除基线
自身并发竞态导致的一行 `抓包中未出现 TCP 协议，跳过` 波动外，findings 数量、
内容/顺序与产物二进制均一致（新版本稳定输出 5 行 skip，与基线 cold-2 及 warm
一致）。

说明：

- `checkBox_10` 默认使用原生流式 pcap 扫描（无法原生还原的协议自动回退 tshark），
  命中达到 `max_hits` 上限会提前停止，因此 100 MB 抓包与 10 MB 抓包耗时接近。
- `checkBox_30`（HTTP 数据提取）会先做协议前置探测；E1 细化 UDP 分类后，未知
  UDP 端口上的明文/短载荷判为非隧道并直接跳过 tshark，标准隧道端口与载荷像内层
  IPv4/IPv6/Ethernet 的 UDP 仍保守回退 tshark，因此组合耗时与单独 `checkBox_10`
  接近。纯日志功能使用内置解析器，不依赖 tshark。
- 旧版迁移基线（同一台机器）：10 MB 组合 462 ms / 161.2 MB、100 MB 组合
  1.56 s / 317.6 MB、64 MB 日志 1.70 s / 308.1 MB；H2（#30）跳过可信抓包的
  tshark 探测并优化原生扫描/日志后，10 MB 组合约 31 ms / 15 MB、64 MB 日志
  4 项约 213 ms / 188 MB。
- 64 MB 日志 `checkBox_61..64` 使用日志解析/统计并行与缓存；`checkBox_65`
  日志关联在 J2 增加命令标签预过滤与字段归一化快速路径后，5 项组合 989→498 ms
  （约 2x）；M2（#47）把 `audit.correlate` 的 `command_of` 改为单遍扫描命令字段/
  索引字段并合并命令标签预筛，关联额外开销 307.6→60.3 ms（-80.4%），最终
  master 复测 61..65 中位 271 ms（3 次：269.1/270.8/275.2 ms，findings 32）。

## H/J/L/M 波优化前后对比

| 优化（PR） | 场景 | 优化前 | 优化后 | 提升 |
| --- | --- | ---: | ---: | ---: |
| 原生扫描/日志二轮（#30） | 10 MB 抓包 `checkBox_10` | 199 ms / 131 MB | 51 ms / 14 MB | 5.6x（RSS -89%） |
| 原生扫描/日志二轮（#30） | 10 MB 抓包 `checkBox_10,checkBox_30` | 193 ms / 132 MB | 35 ms / 15 MB | 6.0x |
| 原生扫描/日志二轮（#30） | 100 MB 抓包 `checkBox_10` | 220 ms / 131 MB | 51 ms / 14 MB | 6.0x |
| 原生扫描/日志二轮（#30） | 100 MB 抓包组合 | 213 ms / 132 MB | 57 ms / 15 MB | 4.5x |
| 原生扫描/日志二轮（#30） | 64 MB 日志 `checkBox_61..64` | 611 ms / 223 MB | 268 ms / 187 MB | 2.7x |
| tshark 缓存/查询合并（#34） | 合成 10 MB `--all`（冷 / 暖） | 4560 / 1521 ms | 4282 / 439 ms | -6% / 3.5x |
| tshark 缓存/查询合并（#34） | `http_ntlm.pcap --all`（冷 / 暖） | 772 / 233 ms | 677 / 63 ms | -12% / 3.7x |
| tshark 缓存/查询合并（#34） | `dns_arp_icmp.pcap --all`（冷 / 暖） | 644 / 195 ms | 576 / 56 ms | -11% / 3.5x |
| tshark 缓存/查询合并（#34） | 64 MB 日志 `checkBox_61..65` | 989 ms | 501 ms | 2.0x |
| tshark 缓存/查询合并（#34） | 64 MB 日志 `checkBox_61..64` | 611 ms | 213 ms | 2.9x |
| 暖态内存/单飞（#43） | 合成 10 MB `--all` 冷态 RSS | 635 MB | 337 MB | **-46.9%** |
| 暖态内存/单飞（#43） | 合成 10 MB `--all` 暖态（耗时 / RSS） | 370.6 ms / 620 MB | 230.8 ms / 302 MB | 1.6x / **-51.3%** |
| 暖态内存/单飞（#43） | 10 MB `bench-10mb.pcap --all` 暖态 | 230.4 ms | 196.3 ms | 1.17x |
| 审计命令单遍扫描（#47） | 64 MB 日志 `checkBox_61..65` | 517.2 ms | 265.2 ms | 1.95x（关联额外开销 -80%） |
| 审计命令单遍扫描（#47） | 64 MB 日志 `checkBox_61..64` | 209.6 ms | 204.9 ms | 波动范围内 |

说明：H2 的 51 ms / 14 MB 来自 #30 报告（10 MB 单功能），最终 master 复测为
30 ms / 14 MB（见上表，受机器负载与输入差异影响）；J2 的冷/暖对比来自 #34 同轮
交替测量，最终 master 复测 `http_ntlm --all` 702/61 ms、`synth10 --all`
4.31 s/602 ms，趋势一致。J2 的 tshark 缓存新增协议层级 `io,phs`、会话统计
`conv,*` 与 HTTP 导出对象 `.objects` 归档，字段缓存 key 改用工具文件元数据
（不再每次执行 `--version`），并合并/派生 HTTP 与 IP 查询；暖启动 `--all`
不再启动 tshark 子进程。L4 进一步把 tshark 磁盘缓存改为逐行流式解析，为
`query_cache`/streams 增加 per-key 单飞、`CompactRows` 扁平紧凑存储与只读
`RowSet` 视图，并让 ipid/端口扫描直接消费紧凑行，避免 8 万–9 万行的大投影分配；
`--all` 冷/暖输出与产物保持一致。

## R 波优化前后对比（#69）

R1b（#69）针对日志解析与审计热点：日志切行改为 `BufReader::fill_buf` + `memchr`
流式扫描（保持 limit/截断/CRLF/BOM/非法 UTF-8/尾行语义，解析线程上限 8→16，
新增分桶单槽缓存）；日志字段统计合并为单遍（超过 40 字段自动回退两遍路径），
`first_value_for_keys` 按 key 优先级单遍取值；审计命令标签改用字节索引预筛，
`command_of_simple` 合并为单个 Vec 排序，单日志跳过跨源索引与关联，总记录
≥4000 时按全局 chunk 并行扫描（线程数 ≤16，保持记录顺序与取消检查）。

基准（release，独立 `FNET_HOME`，base/opt 交替，9 次中位数，`tshark_cache=1`；
RSS 取 wait4 `ru_maxrss`）：

| 优化（PR） | 场景 | 优化前 | 优化后 | 提升 |
| --- | --- | ---: | ---: | ---: |
| 日志/审计热点（#69） | 64 MB 日志 `checkBox_61..64` | 212.7 ms / 187.1 MB | 193.4 ms / 186.9 MB | 1.10x（-9.1%） |
| 日志/审计热点（#69） | 64 MB 日志 `checkBox_61..65` | 274.0 ms / 187.1 MB | 206.3 ms / 186.8 MB | 1.33x（-24.7%） |

`checkBox_10` 10 MB / 100 MB 抓包、`checkBox_10,checkBox_30` 组合与 10 MB
`--all` 暖态（196.2→194.7 ms）无回退；`--all` 冷态 1000.4→1041.6 ms 在噪声范围。
Parity：64 MB 日志 61..64 / 61..65、10 MB / 100 MB pcap、`--all`、
`dns_arp_icmp`、`ftp_smtp_telnet` 与混合 Unicode/宽字段/双日志并行的 findings 与
产物一致；`http_ntlm --all` findings 数一致，未排序报告行序差异与基线自身并行
顺序波动一致（排序后完全一致）。

## T 波优化前后对比（#73）

T1（#73）进一步压缩日志记录与字段统计内存：`FieldMap` 的 `FieldSpan` 改为 3×u32
且 value 紧邻 key 存放，`push_entry` 按 key+value 精确 `reserve_exact`，`insert`
变长替换追加 key+value 并更新 span（64 MB 基准日志 fields_data capacity
31.2 MB → 22.7 MB）；`norm_key_cow` 对已规范化标签零分配复用；`collect_summary_data`
改为单趟按字段在线聚合唯一值/首次出现序号，移除临时值列表与并行二次哈希
（>40 字段仍走原两遍回退路径）。

基准（release，独立 `FNET_HOME`，base=`76af4510` vs opt=`6ff3093c`，交替 9 次中位数，
wait4 `ru_maxrss`）：

| 优化（PR） | 场景 | 优化前 | 优化后 | 提升 |
| --- | --- | ---: | ---: | ---: |
| 日志内存/单趟统计（#73） | 64 MB 日志 `checkBox_61` | 127.5 ms / 187.3 MB | 119.0 ms / 162.1 MB | 1.07x（RSS -13.4%） |
| 日志内存/单趟统计（#73） | 64 MB 日志 `checkBox_61..64` | 198.0 ms / 187.3 MB | 193.6 ms / 168.4 MB | 1.02x（RSS -10.1%） |
| 日志内存/单趟统计（#73） | 64 MB 日志 `checkBox_61..65` | 204.7 ms / 187.0 MB | 203.0 ms / 170.3 MB | 1.01x（RSS -8.9%） |

`checkBox_10` 10 MB / 100 MB pcap 为 28.6→28.3 ms / 38.9→38.9 ms（RSS 波动范围）。
Parity：log61、log61..64、log61..65、bench10、bench100、`dns_arp_icmp --all`、
`ftp_smtp_telnet --all` 的 findings/产物/报告/CSV/stdout/stderr 归一化 diff 一致；
`http_ntlm --all` findings 数一致，报告顺序差异为基线自身并行非确定性（findings.json
归一化后一致）。>40 字段日志自动回退原两遍路径。

## X 波冷启动优化（#86）

X3（#86）针对小抓包多特征冷启动：此前 `TShark::fields()` 每次查询前调用
`known_fields()`，全新 `FNET_HOME` 首次执行 `tshark -G fields`（约 340 ms、
22.6 MB 输出）并解析/写入 8 MB 字段缓存，期间持有全局 `FIELD_LOAD_LOCK`，并行
功能因此普遍出现约 480 ms 固定等待。改为冷启动直接执行 `-T fields` 查询；若
`tshark` 因非法字段失败，从 stderr 逐行识别被拒绝字段并剔除重试，非法字段缓存到
进程内存与 `cache/tshark/invalid_fields_<hash>.txt`，仅当 stderr 无法识别字段名时
回退 `known_fields()`；结果、findings、缓存 key 与日志契约保持一致。

基准（release，`tests/data/http_ntlm.pcap`，独立 `FNET_HOME`，3 次中位数；冷态每次
新建 `FNET_HOME`，暖态复用同一 `FNET_HOME`）：

| 优化（PR） | 场景 | 优化前 | 优化后 | 提升 |
| --- | --- | ---: | ---: | ---: |
| 冷启动字段惰性校验（#86） | 冷 `--preset web` | 560 ms | 228 ms | 2.46x |
| 冷启动字段惰性校验（#86） | 冷 `--preset web` + `feature_parallelism=1` | 853 ms | 540 ms | 1.58x |
| 冷启动字段惰性校验（#86） | 冷 `--preset web` + `tshark_protocol_prefilter=0` | 535 ms | 165 ms | 3.24x |
| 冷启动字段惰性校验（#86） | 冷 `--features checkBox_10` | 464 ms | 88 ms | 5.27x |
| 冷启动字段惰性校验（#86） | 冷 `--features checkBox_30` | 522 ms | 136 ms | 3.84x |
| 冷启动字段惰性校验（#86） | 冷 `--features checkBox_39` | 516 ms | 201 ms | 2.57x |
| 冷启动字段惰性校验（#86） | 冷 `--features checkBox_10,30,39` | 475 ms | 209 ms | 2.27x |
| 冷启动字段惰性校验（#86） | 暖 `--preset web` | 57 ms | 26 ms | 2.19x |
| 冷启动字段惰性校验（#86） | 暖 `--features checkBox_10,30,39` | 55 ms | 28 ms | 1.96x |

冷 `--preset web` 关键 feature_timings：`checkBox_10` 483→90 ms、`checkBox_30`
481→150 ms、`checkBox_39` 482→218 ms、`checkBox_26/46` 548→218 ms。冷
`--preset web` tshark 子进程总耗时 845→604 ms（不再执行 `-G fields`；因
`checkBox_39` 的非法 NTLMSSP 字段多一次失败发现+重试）；冷 `checkBox_10` tshark
调用 2→1 次（总耗时 378→64 ms）。PM 在合并 X1/X2/X3 后的 master 上独立复测
（同机 release，3 次中位）：冷 `--preset web` 595→248 ms（约 2.4x）、冷
`checkBox_10` 478→94 ms（约 5.1x），与上表趋势一致；输出与 findings 契约不变。

## Y 波小抓包二轮优化（#90）

Y3（#90）在 X3 基础上继续压缩小抓包多特征冷启动的串行 critical path：

- ≤8MiB 抓包允许最多 2 个字段/导出查询与 `io,phs` 协议探测并发；缺协议时丢弃
  查询 rows/日志并重置导出目录，保留原 skip 日志与 source_missing 语义；>8MiB 保持串行。
- 首次查询前预剔除现代 tshark 已移除的 `ntlmssp.ntlmauthenticate`/
  `ntlmssp.ntlmchallenge` 并写入 invalid 缓存，仍输出原“tshark 不支持字段，已忽略”日志，
  消除 `checkBox_39` 首次失败重试。
- `http` 超集新增 `http.response` 字段，`http.request`/`http.response` 从同一超集派生
  （需要 `frame.time_delta_displayed` 的查询仍直查）；SQL 请求/响应查询并发执行。

基准（release，`tests/data/*.pcap`，独立 `FNET_HOME`，3 次中位数；子代理交错测量）：

| 优化（PR） | 场景 | 优化前 | 优化后 | 提升 |
| --- | --- | ---: | ---: | ---: |
| 小抓包探测/查询并发（#90） | 冷 `http_ntlm --preset web` | 246 ms | 190 ms | -22.8%（tshark 调用 8→7） |
| 小抓包探测/查询并发（#90） | 冷 `checkBox_39` | 201 ms | 81 ms | 2.48x |
| 小抓包探测/查询并发（#90） | 冷 `checkBox_26,46`（SQL） | 210 ms | 91 ms | 2.31x |
| 小抓包探测/查询并发（#90） | 冷 `checkBox_32`（HTTP 文件导出） | 147 ms | 85 ms | 1.73x |
| 小抓包探测/查询并发（#90） | 冷 `checkBox_10,30,39` | 246 ms | 120 ms | 2.05x |
| 小抓包探测/查询并发（#90） | 冷 `http_ntlm --preset web --shards 4` | 306 ms | 214 ms | 1.43x |
| 小抓包探测/查询并发（#90） | 冷 `http_ntlm --preset web` + `feature_parallelism=1` | 554 ms | 444 ms | 1.25x |
| 小抓包探测/查询并发（#90） | 冷 `checkBox_10` | 91 ms | 96 ms | 持平/噪声 |
| 小抓包探测/查询并发（#90） | 暖 `http_ntlm --preset web` | 29 ms | 30 ms | 持平 |

PM 合并 Y1/Y2 后在 master 上独立复测（同机 release，3 次中位）：冷 `http_ntlm --preset web`
219→167 ms（-24%）、`checkBox_39` 188→80 ms、SQL 26/46 187→85 ms、`checkBox_32`
133→75 ms、`checkBox_10` 88→86 ms、暖 web 28→29 ms。tradeoff：缺协议抓包
（DNS/TLS）因探测与最多 2 个 spec query 并发，tshark 调用次数增加；实测
`dns_arp_icmp --preset web` 75→85 ms、`tls_deep --preset web` 95→100 ms 左右
（子代理测得 tls 97→111 ms）；该回退已在 Z 波 Z1 中收敛（见下节）。21 场景 parity
中 20 场景 stdout/stderr/report/findings/artifacts/job log 一致，仅暖 web 全局
debug 日志的文件名哈希与并行行序不同，report/findings/stdout 完全一致。

## Z 波缺协议冷启动回归收敛（#94）

Z1（#94）修复 Y3 的两个问题：speculative 字段/导出查询只接收 job cancel，probe 判定
缺协议时 abort 只在尝试前后检查，查询进程仍会跑完并可能写入查询/归档缓存；以及缺协议
抓包上 probe 与 speculative tshark 同时启动争用进程启动开销。

- 引入组合取消信号 `CancelSignal { job, abort }`：任一触发即终止 tshark（spawn 前
  已 abort 不启动，abort 轮询 1ms）；取消/缺协议时删除 `.tmp`、不 rename、不写查询
  缓存；`ProbeWait` 让 speculative 查询在提交内存/磁盘缓存前等待 probe 结论；导出
  查询在 probe 确认协议存在前不写 `.objects` 归档并重置输出目录；skip 日志与
  `source_missing` 语义不变。
- 自适应 overlap 门控：过滤条件所需协议全部属于 `{http,http2,http3,websocket,
  ntlmssp,smb,smb2,nbss}`、抓包为合法 pcap/pcapng 且原始载荷不含 `HTTP/`、`GET /`、
  `POST /`、`Host:`、`NTLMSSP`、`\xfeSMB`/`SMB` 等明文标记时，改为 probe-first
  串行；含标记的 web 抓包仍保留 Y3 overlap；未知格式/非 web 过滤保持原 overlap
  （只影响性能，不影响正确性）。提示按 pcap identity 缓存在内存缓存（上限 64 条）。
- `spawn_process` 对瞬时 `ETXTBSY` 重试（最多 10×2ms），修复并行测试 stub 偶发
  `Text file busy`；新增 8 个 tshark 单测（abort 提前终止、组合取消、取消/缺协议
  不写查询与导出缓存、自适应门控、overlap claim RAII 释放）。

基准（release，`tests/data/*.pcap`，独立 `FNET_HOME`，同机 7 次交错测量中位数；
括号为 tshark 调用次数）：

| 优化（PR） | 场景 | pre-Y3 22a08ef9 | Y3 257163ff | Z1 e0f7364d | Z1 vs pre-Y3 |
| --- | --- | ---: | ---: | ---: | ---: |
| 缺协议 abort/门控（#94） | 冷 `http_ntlm --preset web` | 262 ms (8) | 176 ms (7) | 181 ms (7) | -30.9%（Y3 噪声内） |
| 缺协议 abort/门控（#94） | 冷 `dns_arp_icmp --preset web` | 77 ms (1) | 91 ms (3) | 77 ms (1) | 0%（恢复基线） |
| 缺协议 abort/门控（#94） | 冷 `tls_deep --preset web` | 95 ms (2) | 111 ms (4) | 95 ms (2) | 0%（恢复基线） |
| 缺协议 abort/门控（#94） | 冷 `checkBox_39` | 205 ms (3) | 84 ms (2) | 84 ms (2) | -59.0% |
| 缺协议 abort/门控（#94） | 冷 `checkBox_26,46`（SQL） | 206 ms (3) | 90 ms (3) | 86 ms (3) | -58.3% |
| 缺协议 abort/门控（#94） | 冷 `checkBox_32` | 147 ms (2) | 82 ms (2) | 85 ms (2) | -42.2%（噪声） |
| 缺协议 abort/门控（#94） | 冷 `checkBox_10` | 92 ms (1) | 96 ms (1) | 95 ms (1) | 噪声 |
| 缺协议 abort/门控（#94） | 暖 `http_ntlm --preset web` | 31 ms (0) | 32 ms (0) | 34 ms (0) | 噪声（9 次配对 28–30 ms） |

第二轮轮转复测趋势一致（冷 http_ntlm web：Z1 199 / Y3 208 / pre-Y3 269 ms；
dns 75 / 71 / 71 ms；tls 86 / 86 / 86 ms）。22 场景归一化 parity（stdout/stderr/
report/findings/job/artifacts/目录）全部一致，仅个别场景存在并行导致的 report/日志
行序差异；日志排序后一致。限制：HTTP/3（QUIC 二进制）或 keylog 解密 HTTPS 等无明文
标记场景会退回 probe-first，仅少 overlap 收益，结果不变；`MAX_PROBE_OVERLAPS` 保持 2。

## C 波优化前后对比

各 PR 的基线随合并顺序不同，以下数字来自对应 PR 的独立基准；最终综合效果以上表
master 实测为准。

| 优化（PR） | 场景 | 优化前 | 优化后 | 提升 |
| --- | --- | ---: | ---: | ---: |
| 原生 pcap/日志扫描（#12） | 10 MB 抓包 `checkBox_10,checkBox_30` | 325 ms | 204 ms | 1.59x |
| 原生 pcap/日志扫描（#12） | 100 MB 抓包 `checkBox_10,checkBox_30` | 1410 ms | 222 ms | 6.34x |
| 原生 pcap/日志扫描（#12） | 64 MB 日志 `checkBox_61..64` | 1456 ms | 856 ms | 1.70x |
| 原生 pcap/日志扫描（#12） | 100 MB 抓包 `checkBox_10` 无命中 | 2263 ms | 1063 ms | 2.13x |
| 功能并行调度 / tshark 缓存（#11） | 合成 10 MB `--all`（冷缓存） | 25.2 s | 6.82 s | 3.70x |
| 功能并行调度 / tshark 缓存（#11） | `http_ntlm.pcap --all` | 2.37 s | 1.03 s | 2.29x |
| 功能并行调度 / tshark 缓存（#11） | `dns_arp_icmp.pcap --all` | 1.52 s | 0.91 s | 1.68x |
| 功能并行调度 / tshark 缓存（#11） | `ftp_smtp_telnet.pcap --all` | 1.99 s | 0.91 s | 2.18x |
| WebUI 后端（#14） | `findings-live`（3.46 MB 响应） | 28.8 ms | 1.78 ms | 16.2x |
| WebUI 后端（#14） | `report-live-md`（1.12 MB 响应） | 30.3 ms | 0.05 ms | 606x |
| WebUI 后端（#14） | `download-zip-32mb`（32 MB ZIP） | 75.8 ms | 4.21 ms | 18.0x |
| 功能热点（#13） | 合成 10 MB 混合协议 `--all`（冷） | 48.9 s | 24.5 s | ~2.0x |
| 功能热点（#13） | 合成 10 MB 混合协议 `--all`（暖） | 16.5 s | 4.73 s | ~3.5x |
| 功能热点（#13） | 140 个夹具合并 10 MB pcapng `--all`（冷） | 27.9 s | 15.6 s | ~1.8x |
| 功能热点（#13） | 140 个夹具合并 10 MB pcapng `--all`（暖） | 2.79 s | 2.26 s | ~1.2x |
| UDP 预检细化（#20） | 100 MB UDP 抓包 `checkBox_10,checkBox_30` | 1295 ms | 214 ms | ~6.0x |
| UDP 预检细化（#20） | 10 MB UDP 抓包 `checkBox_10,checkBox_30` | 315 ms | 195 ms | ~1.6x |
| 日志热点优化（#22） | 64 MB 日志 `checkBox_61..64`（CLI 总耗时 / 峰值 RSS） | 976 ms / 251 MB | 616 ms / 229 MB | 1.58x |

### WebUI 日志渲染（G1，合成 30000 行，Chrome headless）

| 场景 | 基线 | 新实现（分页窗口 + 分批渲染） |
| --- | --- | --- |
| 初始渲染 30000 行 | 1 个长任务 1551 ms，DOM 6000 行 | 0 长任务，459 ms，DOM 1000 行 |
| 过滤变更（level=warn，匹配 6000） | 同步阻塞 104 ms，DOM 4000 行 | 同步 8.8 ms，总 41.8 ms，DOM 1000 行 |
| 流式 5×5000 行 | 5 个长任务合计 972 ms，DOM 6000 行 | 0 长任务，DOM 1000 行 |

说明：基线为 master 旧版 app.js；测试 harness 未 mock 的端点产生 1 条 404，真实
服务端到端冒烟（http_ntlm.pcap）为 console 0 error / failed requests 0。

补充说明：

- C1 的 100 MB 组合 222 ms 数据采集于 UDP 隧道保守回退修复之前；该回退曾使
  组合耗时回到 1.30 s。E1（#20）在保留标准隧道端口与内层 IP/Ethernet 载荷保守
  回退的前提下，把非隧道 UDP 判为 `Other`，最终 master 组合耗时恢复到
  195 ms（10 MB）/ 214 ms（100 MB）。
- C4 的 `smb_password` 热点在缓存预热后从约 11.77 s 降到约 0.01 s。
- W 波新增每功能耗时观测：`job.json` 写入 `feature_timings`（毫秒，key 与
  `feature_status` 一致），WebUI 在分析日志页「运行诊断」按耗时降序展示，便于后续
  性能优化直接定位慢功能与做回归对比。
- 并行调度与缓存由 `feature_parallelism`、`tshark_max_concurrency`（默认 `0` =
  自动 `min(CPU, 8)`）、任务级 tshark 内存缓存（32 MB / 256 条）、进程级查询缓存
  （64 项 / 160 MiB，紧凑行存储 + per-key 单飞）、磁盘 TSV/对象归档缓存（默认
  512 MB / 14 天，流式解析）与流重组缓存（8 项 / 192 MiB，单飞共享 `Arc`）控制，
  均为有界缓存。
