# Rust 重构：构建、差分测试与性能基准

Fnet 正在推进 Rust 版本（`fnet-rs`）。Rust 二进制保持与 Python
`python3 -m fnet` 相同的无界面 CLI 契约：

```bash
python3 -m fnet -C <input> --features <f1,f2> [--param k=v] --json
rust/target/release/fnet-rs -C <input> --features <f1,f2> [--param k=v] --json
```

两者都向 stdout 输出 `{ok, job, findings, count, kinds, artifacts}`，并把
`findings.json`（`{"job","count","findings":[...]}`，含 `seq`/`id`）与
`report.txt` 写到 `<FNET_HOME>/cache/jobs/<id>/`。本页说明如何构建、运行、
做 Python/Rust 差分测试以及跑性能基准。

> 现状：Rust 实现位于 `rust/`（Cargo workspace）。在二进制尚未构建或功能
> 尚未补齐时，差分脚本会明确报告 `MISSING`/`DIFF`；当前覆盖情况见文末
> **TODO（待集成后更新）**。

## 构建与运行

```bash
cd rust
cargo build --release          # 产物: rust/target/release/fnet-rs
cd ..

# 建议用独立 FNET_HOME 隔离配置/缓存/日志
FNET_HOME=/tmp/fnet-rs-dev rust/target/release/fnet-rs \
    -C tests/data/http_ntlm.pcap \
    --features checkBox_10,checkBox_30,checkBox_39 --json

# 日志输入（不需要 tshark）
FNET_HOME=/tmp/fnet-rs-dev rust/target/release/fnet-rs \
    -C access.log --features checkBox_61,checkBox_62,checkBox_63,checkBox_64 --json
```

`--features` 接受复选框 id（如 `checkBox_10`）与处理器名（如
`protocols.http2`、`webshell.decrypt`）。`--json` 模式 stdout 只输出 JSON，
诊断信息写到 stderr。

## 差分测试：`scripts/rust_parity.py`

仅使用 Python 标准库（3.10+），每次运行都为子进程创建独立的临时
`FNET_HOME` 并在结束后清理，不会污染真实的 `~/.cache/fnet`；
`FNET_ASSETS` / `FNET_TOOLS` 保持默认。

```bash
python3 scripts/rust_parity.py --selftest          # 归一化/比较逻辑自检
python3 scripts/rust_parity.py --dry-run           # 只列出计划用例
python3 scripts/rust_parity.py --python-only       # 只跑 Python 侧冒烟
python3 scripts/rust_parity.py                     # Python vs Rust 全量对比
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
python3 scripts/bench_rust.py --sizes 10,100,1000 \
    --out docs/RUST_PERFORMANCE.md                       # 写出 Markdown + JSON
```

每次测量都在独立 worker 子进程与独立 `FNET_HOME` 中运行目标 CLI，并在
`config.ini` 写入 `tshark_cache = 0`（与 `scripts/bench.py` 一致）；记录
墙钟时间与 `resource.getrusage` 的 `RUSAGE_SELF`/`RUSAGE_CHILDREN` 峰值
RSS，输出加速比表（Python 耗时 / Rust 耗时）与 findings 数量一致性。
支持 `--python-only`、`--rust-only`、`--quick`、`--skip-log`、`--repeat`、
`--timeout`；Rust 二进制缺失时给出明确错误与构建提示（退出码 `2`）。
`--out` 会同时写出同名 `.json`，并拒绝覆盖 `docs/PERFORMANCE.md`
（及 `docs/PERFORMANCE.json`）。

## TODO（待集成后更新）

以下内容需要 Rust 集成者在二进制落地后补充/核对：

- [ ] 已实现并通过差分测试的功能清单（复选框/处理器维度）与尚未实现的差距。
- [ ] Rust 侧对 `--param`、`--all`、`--shards`、日志输入、外部工具
      （`tshark` 等）的覆盖情况。
- [ ] 已知行为差异与兼容性注意事项（字段顺序、错误文案、报告格式等）。
- [ ] 实机基准结果与结论（可链接到 `docs/RUST_PERFORMANCE.md`，请勿覆盖
      `docs/PERFORMANCE.md`）。
- [ ] 构建/发布说明（目标平台、交叉编译、CI 集成方式）。
