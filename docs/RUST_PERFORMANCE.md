# Rust 重构性能对比

本文件由 `scripts/bench_rust.py` 生成，请勿手工编辑。

```bash
python3 scripts/bench_rust.py --sizes 10,100
```

## 运行环境

| 项目 | 值 |
| --- | --- |
| fnet | 2.21.3 |
| python | 3.14.10 |
| platform | Linux-7.3.9-zen1-1-zen-x86_64-with-glibc2.44 |
| cpu_count | 24 |
| tshark | TShark (Wireshark) 5.0.1. |
| rust_bin | /home/fyfhcgch/.capy/worktrees/jam_01MB5RNF0171RA65N9P1BS7JNN/fnet/rust/target/release/fnet-rs |
| rust_bin_exists | yes |
| generated | 2026-12-31 22:49:25 |

## 方法

- 合成抓包由 `scripts/bench.py:write_capture` 生成（1200 字节 UDP 包，含 DNS、明文与二进制载荷）；合成日志为确定性 auth/ceph 风格文本日志。
- 每次测量在独立子进程和独立 `FNET_HOME` 中运行目标 CLI，`config.ini` 写入 `tshark_cache = 0`。
- 计时为整个 CLI 调用的墙钟时间（含 tshark 解析、报告与结果落盘）；峰值 RSS 取 `resource.getrusage` 的 `RUSAGE_CHILDREN`/`RUSAGE_SELF` 最大值。
- 加速比 = Python 耗时 / Rust 耗时；同一台机器重复运行会有波动。

## 结果

| 输入 | 大小 | 功能 | Python 耗时 | Rust 耗时 | 加速比 | Python 峰值 RSS | Rust 峰值 RSS | 结果一致 |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | :---: |
| `pcap-10mb` | 10 MB | `checkBox_10,checkBox_30` | 2.73 s | 462 ms | 5.92x | 406.4 MB | 161.2 MB | 是 |
| `pcap-100mb` | 100 MB | `checkBox_10,checkBox_30` | 5.87 s | 1.56 s | 3.75x | 311.0 MB | 317.6 MB | 否 |
| `log-64mb` | 64 MB | `checkBox_61,checkBox_62,checkBox_63,checkBox_64` | 1.6 min | 1.70 s | 58.10x | 242.5 MB | 308.1 MB | 是 |
