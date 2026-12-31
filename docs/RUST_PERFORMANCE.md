# Rust 性能基准

本页记录 `fnet-rs` 在合成输入上的实测耗时与峰值 RSS（迁移阶段使用
`scripts/bench_rust.py` 生成；该脚本与 Python 基线实现已在重构完成后移除）。

## 运行环境

| 项目 | 值 |
| --- | --- |
| fnet | 2.21.3 |
| platform | Linux-7.3.9-zen1-1-zen-x86_64-with-glibc2.44 |
| cpu_count | 24 |
| tshark | TShark (Wireshark) 5.0.1 |
| 构建 | `cargo build --release --workspace`（LTO thin，codegen-units=1） |
| 测量时间 | 2026-12-31 |

## 方法

- 合成抓包由 `scripts/bench.py:write_capture` 生成（1200 字节 UDP 包，含 DNS、
  明文与二进制载荷）；合成日志为确定性 auth/ceph 风格文本日志。
- 每次测量在独立子进程与独立 `FNET_HOME` 中运行 `fnet-rs`，`config.ini` 写入
  `tshark_cache = 0`。
- 计时为整个 CLI 调用的墙钟时间（含 tshark 解析、报告与结果落盘）；峰值 RSS 取
  `resource.getrusage` 的 `RUSAGE_CHILDREN`/`RUSAGE_SELF` 最大值。

## 结果

| 输入 | 大小 | 功能 | Rust 耗时 | Rust 峰值 RSS | findings |
| --- | ---: | --- | ---: | ---: | ---: |
| `pcap-10mb` | 10 MB | `checkBox_10,checkBox_30` | 462 ms | 161.2 MB | 210 |
| `pcap-100mb` | 100 MB | `checkBox_10,checkBox_30` | 1.56 s | 317.6 MB | 210 |
| `log-64mb` | 64 MB | `checkBox_61,checkBox_62,checkBox_63,checkBox_64` | 1.70 s | 308.1 MB | 32 |

说明：`checkBox_10` 在 Rust 版中默认使用原生流式 pcap 扫描（无法原生还原的协议
自动回退 tshark）；日志功能使用内置解析器与缓存，不依赖 tshark。同一台机器重复
运行会有波动。
