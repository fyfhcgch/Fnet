# Rust 性能基准

本页记录 `fnet` 在合成输入上的实测耗时与峰值 RSS，以及 C/H/J 波性能优化的前后对比。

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

## 最终基准（合并全部 H/I/J 波后，master 实测）

| 输入 | 大小 | 功能 | 中位耗时 | 峰值 RSS | findings |
| --- | ---: | --- | ---: | ---: | ---: |
| `bench-10mb.pcap` | 10 MB | `checkBox_10` | 30 ms | 14 MB | 210 |
| `bench-10mb.pcap` | 10 MB | `checkBox_10,checkBox_30` | 31 ms | 15 MB | 210 |
| `bench-100mb.pcap` | 100 MB | `checkBox_10` | 43 ms | 14 MB | 210 |
| `bench-100mb.pcap` | 100 MB | `checkBox_10,checkBox_30` | 44 ms | 15 MB | 210 |
| `bench-64mb.log` | 64 MB | `checkBox_61..64` | 213 ms | 188 MB | 32 |
| `bench-64mb.log` | 64 MB | `checkBox_61..65`（含日志关联） | 498 ms | 188 MB | 32 |

`--all` 暖态/冷态复测（同机最终 master，3 次中位）：`http_ntlm.pcap` 702 ms 冷 /
61 ms 暖（35 findings）、`dns_arp_icmp.pcap` 576 ms 冷 / 58 ms 暖（20 findings）、
合成 10 MB `synth10.pcap` 4.31 s 冷 / 602 ms 暖（520 findings）。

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
  （约 2x）。

## H/J 波优化前后对比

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

说明：H2 的 51 ms / 14 MB 来自 #30 报告（10 MB 单功能），最终 master 复测为
30 ms / 14 MB（见上表，受机器负载与输入差异影响）；J2 的冷/暖对比来自 #34 同轮
交替测量，最终 master 复测 `http_ntlm --all` 702/61 ms、`synth10 --all`
4.31 s/602 ms，趋势一致。J2 的 tshark 缓存新增协议层级 `io,phs`、会话统计
`conv,*` 与 HTTP 导出对象 `.objects` 归档，字段缓存 key 改用工具文件元数据
（不再每次执行 `--version`），并合并/派生 HTTP 与 IP 查询；暖启动 `--all`
不再启动 tshark 子进程。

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
- 并行调度与缓存由 `feature_parallelism`、`tshark_max_concurrency`（默认 `0` =
  自动 `min(CPU, 8)`）、任务级 tshark 内存缓存（32 MB / 256 条）、进程级查询缓存
  （64 项 / 160 MiB）、磁盘 TSV/对象归档缓存（默认 512 MB / 14 天）与流重组缓存
  （8 项 / 192 MiB）控制，均为有界缓存。
