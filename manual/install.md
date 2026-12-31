---
layout: page
title: 安装与启动
permalink: /manual/install/
description: 安装 Fnet：构建 Rust 版 fnet-rs、tshark 依赖、可选工具、启动 WebUI、配置目录与第一次分析。
---

## 系统要求

Fnet 的主实现是 Rust 重写版 `fnet-rs`（`rust/` Cargo workspace），Python 版保留为
差分测试 oracle 与兼容参考。

| 项目 | 要求 |
| --- | --- |
| Rust | stable 工具链（edition 2021，用于构建 `fnet-rs`） |
| 协议解析 | `tshark`（Wireshark 自带；抓包功能必需，纯日志分析不需要） |
| Python | 可选：运行 `fnet-rs` 不需要；仅 Python 版与差分脚本需要 3.10+ |
| 第三方 Python 包 | 运行时**不需要**，Python 版全部使用标准库 |
| 磁盘 | 约 10 MB 程序文件 + Rust 构建产物；分析产出写入用户缓存目录 |

`tshark` 是抓包分析必需的依赖，Rust 版与 Python 版都通过它做协议字段解析；文本
日志由内置解析器处理，不依赖 `tshark`。

### 安装 tshark

```bash
# Debian / Ubuntu
sudo apt install tshark

# Fedora
sudo dnf install wireshark-cli

# macOS
brew install wireshark

# Arch
sudo pacman -S wireshark-cli
```

Windows 安装 [Wireshark](https://www.wireshark.org/download.html) 时勾选命令行工具，
并把安装目录（默认 `C:\Program Files\Wireshark`）加入 `PATH`。装完用
`tshark -v` 确认能输出版本号。

如果 `tshark` 不在 `PATH` 中，可以在 `config.ini` 的 `[paths]` 段写入绝对路径：

```ini
[paths]
tshark = C:\Program Files\Wireshark\tshark.exe
```

## 构建并启动 Rust 版（推荐）

```bash
git clone https://github.com/fyfhcgch/Fnet
cd Fnet
cd rust && cargo build --release && cd ..    # 产物：rust/target/release/fnet-rs
./rust/target/release/fnet-rs
```

默认监听 `127.0.0.1:8765` 并自动打开浏览器。请从仓库根目录运行 `fnet-rs`（或设置
`FNET_ASSETS=$PWD/fnet/assets`），以便找到 WebUI 静态页面、字典与默认配置。
常用参数：

```bash
./rust/target/release/fnet-rs --no-browser     # 不自动打开浏览器
./rust/target/release/fnet-rs --port 9000      # 换端口
./rust/target/release/fnet-rs --host 0.0.0.0   # 监听所有网卡（注意安全）
./rust/target/release/fnet-rs capture.pcapng   # 启动后预选抓包
```

也可以把二进制装进 `PATH`（之后示例可简写为 `fnet-rs`）：

```bash
cargo install --path rust/crates/fnet-cli
# 或
alias fnet-rs=$PWD/rust/target/release/fnet-rs
```

<p class="note">
  WebUI 只绑定本机回环地址，每次启动生成随机 token，写操作需要携带 token。
  除非在隔离环境，不要把 <code>--host</code> 改成 <code>0.0.0.0</code>。
</p>

## Python 版本（保留，差分 oracle）

原有 Python 3.10+ 标准库实现保留在 `fnet/`，CLI 参数、WebUI 页面与输出目录与
Rust 版一致，作为差分测试 oracle 与兼容参考：

```bash
python3 -m fnet
# 或安装成命令（PyPI 发行名是 fnet-ctf，安装后仍是 fnet 命令）
pipx install fnet-ctf
# 或从源码
python3 -m pip install .
fnet
```

下文命令默认使用 Rust 版 `fnet-rs`；Python 版等价写法是把 `fnet-rs` 换成
`python3 -m fnet`。Rust 版的完整说明、功能覆盖与已知差异见
[Rust 加速版]({{ '/manual/rust/' | relative_url }})。

## 第一次分析

<ol class="steps">
  <li>
    打开 <code>http://127.0.0.1:8765</code>，把 pcap / pcapng 或文本日志拖到左侧虚线框，
    或在下方的输入框里填写本机路径后点“使用”。
  </li>
  <li>
    左侧已按 14 个分类列出 57 个功能，默认勾选“关键字检测”和“HTTP数据提取”；
    上传 <code>.log</code>/<code>.txt</code>/<code>.jsonl</code>/<code>.csv</code>
    时会自动切换到日志功能。不确定时可以先点“全选”，或只勾与本题相关的功能。
  </li>
  <li>
    点击右上角“开始分析”，日志与进度会实时滚动；随时可以“取消”，已完成的产出保留。
  </li>
  <li>
    在“分析结果”页查看凭据、哈希、flag、导出文件等汇总，支持搜索、排序、
    按帧号下钻与导出 CSV。
  </li>
  <li>
    在“产出文件”页下载还原的文件，或从“文件”菜单导出 Markdown / HTML 报告。
  </li>
</ol>

同一次分析也可以完全在终端完成：

```bash
fnet-rs -C capture.pcapng                       # 只跑默认勾选项
fnet-rs -C ceph.log                             # 日志默认 5 项
fnet-rs -C capture.pcapng --all                 # 跑全部 57 个功能
fnet-rs -C capture.pcapng --features checkBox_10,webshell.decrypt
```

## 输出与配置在哪

| 内容 | Linux | Windows / macOS |
| --- | --- | --- |
| 配置文件 | `~/.config/fnet/config.ini` | `%APPDATA%\Fnet\config.ini` 等 |
| 任务产出 | `~/.cache/fnet/jobs/<job-id>/` | 对应用户目录下的 `cache/jobs/` |
| 日志 | `~/.local/state/fnet/logs/` | 对应用户目录下的 `logs/` |

每个任务目录包含 `report.txt`、`report.md`、`report.html`、`findings.json`、
`findings.csv` 以及各功能导出的文件。想让配置、缓存、日志集中到某个目录时，
用环境变量隔离：

```bash
FNET_HOME=/tmp/fnet-scratch fnet-rs --no-browser
```

## 常用配置项

配置文件是普通 INI，改完重启生效：

| 键 | 默认值 | 说明 |
| --- | --- | --- |
| `max_upload_mb` | `1024` | WebUI 上传大小上限 |
| `tshark_timeout` | `600` | 单次 tshark 调用超时（秒） |
| `tshark_retry` | `1` | 超时或失败后的重试次数 |
| `tshark_cache` | `1` | 按抓包与字段集缓存解析结果 |
| `tshark_max_rows` | `2000000` | 单次提取的最大行数 |
| `tshark_max_field_kb` | `256` | 单个字段的最大字节数 |

## 可选工具

缺失时对应功能会降级并在日志里给出提示，不影响其它分析：

| 工具 | 用途 |
| --- | --- |
| `java` | 反编译、部分 Webshell / 序列化分析 |
| `hashcat` / `john` | 哈希与握手包破解 |
| `foremost` / `binwalk` | 文件分离与固件提取 |
| `aircrack-ng` / `hcxtools` | Wi-Fi 握手处理与 22000 格式 |
| `pcapfix` | 修复损坏的 pcap |
| `etl2pcapng` | Windows ETL 转 pcapng |
| `pyrdp-player` | RDP 会话回放 |
| `wireshark` | 从日志帧号直接跳转到 Wireshark |

用下面的命令查看本机检测结果：

```bash
fnet-rs --doctor
fnet-rs --list-tools
```
