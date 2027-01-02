---
layout: page
title: 命令行
permalink: /manual/cli/
description: Fnet 无界面用法：参数、功能选择、参数传递、批处理与退出码。
---

命令行和 WebUI 共用同一套分析与产出。加 `-C` 就不会启动 WebUI，日志直接打印到
终端，适合批量处理、脚本和没有图形界面的机器。第一次使用建议先跟着
[实战教程]({{ '/manual/tutorial/' | relative_url }})走一遍。

下文命令使用 `fnet`（构建见[安装与启动]({{ '/manual/install/' | relative_url }})；
`fnet` 指 `rust/target/release/fnet`，可加入 `PATH` 或设置别名）。

## 基本用法

```bash
fnet -C capture.pcapng                    # 抓包：只跑默认勾选项
fnet -C access.log                        # 日志：默认跑 5 项日志功能
fnet -C capture.pcapng --all              # 全部 57 个功能
fnet -C capture.pcapng --features checkBox_10,http.extract
```

`-C` 接受 pcap / pcapng 抓包，也接受 `.log` / `.txt` / `.jsonl` / `.csv` 文本
日志。不带 `--features` 时，抓包默认勾选 2 项（关键字检测、HTTP 数据提取），
日志默认勾选“日志分析”分类的 5 项；显式 `--features` / `--all` 会覆盖默认值。
日志分析使用内置解析器，不需要 `tshark`。

输出结构：

```
任务 3f9c2a | capture.pcapng | 2 个功能
输出目录: /home/you/.cache/fnet/jobs/3f9c2a
--------------------------------------------------------------
[10:24:01] 开始分析 ...
...
--------------------------------------------------------------
报告: .../report.txt
Markdown 报告: .../report.md
HTML 报告: .../report.html
结构化结果: .../findings.json
结果 CSV: .../findings.csv
共记录 42 条结构化结果（WebUI 的“分析结果”页可排序筛选）
```

## 功能与参数覆盖

`fnet` 实现了全部 57 个复选框功能、9 个 `protocols.*` 与 7 个额外处理器，支持
`--features`、`--all`、`--param`、`--rules`、`--resume`、`--compare`、`--json`、
`--list-features`、`--doctor`、`--mcp`、`--pcap-over-ip` 与 WebUI 参数。

```bash
cd rust && cargo build --release && cd ..
FNET_HOME=/tmp/fnet-dev ./rust/target/release/fnet \
  -C capture.pcapng --features checkBox_10,checkBox_30 --json
FNET_HOME=/tmp/fnet-dev ./rust/target/release/fnet \
  -C access.log --features checkBox_61,checkBox_62,checkBox_63,checkBox_64
```

- 抓包功能需要 `tshark`，纯日志分析不需要。
- 请从仓库根目录运行（或设置 `FNET_ASSETS`）；`--shards N` 会对可分片功能
  （当前为 `text_scan.keyword_scan`）按帧区间真正并行执行，其余跨帧关联/流重组/
  解密功能保持整包，findings 与帧号与单分片一致。
- 冷启动字段校验采用惰性策略：跳过首次 `tshark -G fields` 字段表预加载，非法字段
  按需从 stderr 识别并缓存；≤8MiB 小抓包还允许协议探测与最多 2 个字段/导出查询并发，
  HTTP 超集派生 request/response、SQL 请求响应并发；probe 判缺协议时立即终止
  speculative 查询且不写缓存，无明文 web 标记的小抓包 web/ntlm/smb 查询改用 probe-first
  串行（DNS/TLS 缺协议回退恢复基线）；小抓包多特征冷启动更快，输出契约不变。
- 构建、性能基准、测试与已知差异见
  [Rust 加速版]({{ '/manual/rust/' | relative_url }})。

## 参数一览

| 参数 | 说明 |
| --- | --- |
| `capture` | 要分析的抓包（pcap / pcapng / cap / dmp / etl）或文本日志（.log / .txt / .jsonl / .csv） |
| `-C`, `--cli` | 不启动 WebUI，直接在终端运行 |
| `--features a,b` | 逗号分隔的功能，可写复选框编号或功能名 |
| `--preset ID` | 应用场景预设（`web`/`creds`/`c2`/`ics`/`logs`/`full`）；与 `--features` 同用时取并集（预设在前），`--all` 仍全选 |
| `--list-presets` | 列出 6 个场景预设（搭配 `--json` 输出结构化结果） |
| `--all` | 运行全部 57 个功能 |
| `--param KEY=VALUE` | 传给功能的参数，可重复 |
| `--json` | 结束后只向 stdout 输出 JSON（任务、findings、统计与产出） |
| `--rules PATH` | 导入正则 / YARA 子集规则文件，命中写入 findings |
| `--shards N` | 可分片功能（当前为关键字扫描）按 N 个帧区间并行执行 |
| `--resume JOB_ID` | 继续已暂停或中断的任务 |
| `--compare BASE TARGET` | 对比两个任务的 findings（新增 / 消失 / 共有） |
| `--compare-format FORMAT` | `--compare` 输出格式：`text`（默认）/`json`/`csv`/`html`/`markdown`；与 `--json` 组合见下文 |
| `--compare-output PATH` | 把 `--compare` 结果写入文件（缺省写 stdout；仅与 `--compare` 搭配） |
| `--wpa-psk VALUE` | 已知 Wi-Fi 口令或 64 位 PMK，解密后继续取证 |
| `--keytab PATH` | Kerberos keytab，用于解密 TGT / TGS 响应 |
| `--kerberos-password PASS` | 用账号口令派生 Kerberos 密钥 |
| `--kerberos-key HEX` | 原始 Kerberos 密钥（AES / RC4） |
| `--config PATH` | 使用指定的 `config.ini` |
| `--list-features` | 列出全部功能（`*` 为默认勾选）；搭配 `--json` 输出结构化功能列表 |
| `--list-tools` | 列出依赖的外部工具；搭配 `--json` 输出结构化工具列表 |
| `--doctor` | 检查 tshark / java / hashcat 等环境；搭配 `--json` 输出结构化检查结果 |
| `--clean-cache` | 按 TTL 与容量上限清理 tshark 结果缓存后退出；WebUI“设置 → 存储与清理…”提供同类清理、已完成任务与未引用上传清理 |
| `--version` | 显示版本 |
| `--host` / `--port` | 仅 WebUI 模式：监听地址与端口 |
| `--no-browser` | 仅 WebUI 模式：不自动打开浏览器 |

`--features` 支持两种写法，混用也可以：

- 复选框编号：`checkBox_10`、`checkBox_24`
- 功能名：`http.extract`、`tls.decrypt`、`protocols.smb2`

`--preset` 可选 `web`、`creds`、`c2`、`ics`、`logs`、`full`，展开为对应复选框集合；
WebUI 侧栏的“场景预设”胶囊条与 `GET /api/meta` 的 `presets` 使用同一份 Rust 注册表。

带点的功能名即使没有复选框也能直接运行，例如
`--features protocols.redis,forensics.correlate`。

## 传递功能参数

`--param` 把值传给所有功能，各功能只读取自己认识的键。常用键：

| 参数 | 用于 | 示例 |
| --- | --- | --- |
| `tls_keylog` | TLS 解密 | `--param tls_keylog=/path/sslkeys.log` |
| `tls_private_key` | TLS 解密（非前向保密套件） | `--param tls_private_key=/path/server.pem` |
| `tls_key_passphrase` | 带口令的私钥 | `--param tls_key_passphrase=secret` |
| `shiro_key` | Shiro | `--param shiro_key=kPH+bIxk5D2deZiIxcaaaA==` |
| `shiro_mode` | Shiro | `auto` 或 `diy` |
| `webshell_password` | Webshell | `--param webshell_password=pass` |
| `webshell_mode` | Webshell | `auto` / `behinder` / `godzilla` 等 |
| `sql_success` | SQL 盲注 | 成功响应的特征文本 |
| `sql_regex` | SQL 盲注 | 自定义提取正则 |
| `keywords` | 关键字检测 | `--param keywords="flag{;ctf"` |
| `log_fail_regex` | 日志异常检测 | 自定义失败关键字正则 |
| `log_fail_threshold` | 日志异常检测 | 实体失败次数阈值（默认 3） |
| `log_fail_ratio` | 日志异常检测 | 实体失败率阈值（默认 0.5） |
| `log_success_regex` | 日志实体统计 | 自定义“成功”口径正则（IGNORECASE），命中即计一次成功，如 `--param log_success_regex="Key: key_"` |
| `log_subnet_prefix` | 日志实体统计 | 网段维度的 IPv4 前缀，8–32，默认 24，非法时回退 24；IPv6 固定 /64，如 `--param log_subnet_prefix=16` |
| `log_extra_paths` | 跨源日志关联 | 要一起关联的其它日志，逗号/分号/换行分隔，最多 8 个，如 `--param log_extra_paths=/var/log/kube-apiserver.log` |
| `log_correlate_window` | 跨源日志关联 | 关联时间窗口（秒），默认 5，范围 0–3600 |
| `log_cluster_gap` | 跨源日志关联 | 高危执行聚成同一活动簇的最大间隔（秒），默认 60 |
| `log_risk_threshold` | 跨源日志关联 | 命令风险分阈值，默认 45，范围 1–100 |
| `wordlist` | 字典类功能 | 自定义字典路径 |

`--param` 的值写成 `true` / `false` 会被解析为布尔值。

## 机器可读输出

`--json` 让无头分析只向 stdout 写一个 JSON 对象，日志仍写入任务目录，便于
脚本、CI 与流水线消费：

```bash
fnet -C capture.pcapng --features checkBox_10 --json > result.json
jq -r '.job.status, .count,
  (.findings[] | select(.kind == "credential" or .kind == "hash" or .kind == "flag")
   | "\(.kind) \(.summary)")' result.json
```

JSON 顶层包含 `ok`、`job`、`findings`、`count`、`kinds`、`stats` 与
`artifacts`；任务失败时 `ok` 为 `false`，退出码仍按上一节规则返回。

## 断点、分片与任务对比

任务会在每个功能结束时把进度写进 `job.json`。暂停或中断后可以续跑：

```bash
fnet -C capture.pcapng --all
# Ctrl+C 或 WebUI 里点“暂停”后，用任务 id 继续
fnet --resume 3f9c2a1b7d4e5f60
```

可分片功能（当前为关键字扫描 `checkBox_10` / `text_scan.keyword_scan`）支持按
帧区间并行分片，适合大包多核加速：

```bash
fnet -C capture.pcapng --features checkBox_10 --shards 4
```

流重组、跨帧关联与解密类功能需要完整会话，永远整包执行；分片只影响注册表里
标记 `shardable` 的功能，合并后 findings 与帧号与单分片一致。对比两个任务的发现：

```bash
fnet --compare 3f9c2a1b7d4e5f60 8a1b2c3d4e5f6071 --json
fnet --compare 3f9c2a1b7d4e5f60 8a1b2c3d4e5f6071 --compare-format markdown --compare-output diff.md
fnet --compare 3f9c2a1b7d4e5f60 8a1b2c3d4e5f6071 --compare-format html > diff.html
```

结果包含 `added`、`removed`、`common` 与按类别统计，WebUI 的“任务历史 →
对比两个任务”使用同一实现。

## 解密与自定义规则

```bash
# 已知 Wi-Fi PSK：解密 802.11 数据帧，再把明文送回 HTTP/DNS/凭据分析
fnet -C wifi.pcap --features checkBox_18 --wpa-psk 'password'

# Kerberos：keytab、账号口令或原始密钥
fnet -C krb5.pcap --features checkBox_45 --keytab /etc/krb5.keytab
fnet -C krb5.pcap --features checkBox_45 \
  --kerberos-password 'P@ssw0rd' --kerberos-key 0123456789abcdef

# 自定义规则：逐行正则，或 YARA 子集（strings/condition）
fnet -C capture.pcapng --features checkBox_30 --rules rules.yar
```

规则命中的结果类别是 `rule`，会出现在 `findings.json`、CSV 与报告里。
规则正则支持前后向断言与反向引用（`fancy-regex` 兼容层），无法编译的规则会
给出错误或跳过提示。WebUI 导入的规则保存在 `paths.rules_file`，后续任务会自动
沿用；命令行 `--rules` 只对当次任务生效。

## 批处理

```bash
#!/usr/bin/env bash
set -u
for input in samples/*.pcapng logs/*.log; do
  echo "== $input"
  fnet -C "$input" --all \
    --param tls_keylog="$HOME/keys/sslkeys.log" || echo "  失败: $?"
done
```

每个任务有独立目录，互不覆盖。需要把配置、缓存与日志隔离到别处时：

```bash
FNET_HOME=/tmp/fnet-batch fnet -C a.pcapng --all
```

## 退出码

| 退出码 | 含义 |
| --- | --- |
| `0` | 任务完成 |
| `1` | 任务失败（查看输出目录里的报告与日志） |
| `2` | 参数或输入有误（文件不存在、功能名未知等） |
| `130` | 被 Ctrl+C 取消 |

单个功能失败不会让整个任务以 `1` 退出——任务继续跑完，失败原因记在日志里。
脚本里如果需要“严格失败”，可以检查输出目录中的报告与 `findings.json`。

## 环境变量

| 变量 | 作用 |
| --- | --- |
| `FNET_HOME` | 把配置、缓存、日志集中到指定目录 |
| `FNET_ASSETS` | 覆盖内置资源目录（字典、密钥表、默认配置） |
| `FNET_TOOLS` | 追加便携工具目录（tshark、foremost 等） |

## 与 WebUI 的选择

- 只分析一个包、想看图表或整理报告 → 用 WebUI
- 批量跑样例、接入流水线、在无图形界面的机器上 → 用命令行
- 两者可以同时用：命令行跑出的任务同样记录在任务历史里
