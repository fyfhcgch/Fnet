---
layout: default
title: Fnet — 面向 CTF 与流量取证的流量分析工具箱
description: Rust 重写的 CTF 与流量取证工具箱：把 pcap 或文本日志拖进浏览器，勾选需要的检查项，得到 flag、凭据、还原文件与解密流量。本地运行、抓包解析交给 tshark。
---

<div class="hero">
  <h1>Fnet</h1>
  <p class="tagline">面向 CTF 与流量取证的开源流量分析工具箱</p>
  <p class="lead">
    把 pcap / pcapng 或文本日志拖进浏览器，勾选要查的项，就能拿到 flag、凭据、
    还原的文件和解密后的流量。使用 <strong>Rust</strong> 实现（<code>fnet</code>），
    全部在本机运行；抓包解析交给 tshark，日志分析由内置解析器完成。
  </p>
  <p class="cta-row">
    <a class="btn" href="{{ '/manual/tutorial/' | relative_url }}">开始实战</a>
    <a class="btn ghost" href="{{ '/manual/install/' | relative_url }}">安装与启动</a>
    <a class="btn ghost" href="{{ '/manual/rust/' | relative_url }}">Rust 加速版</a>
    <a class="btn ghost" href="{{ '/manual/features/' | relative_url }}">浏览 57 项功能</a>
    <a class="btn ghost" href="https://github.com/fyfhcgch/Fnet">GitHub 仓库</a>
    {%- if site.version %}
    <span class="badge version-badge">v{{ site.version }}</span>
    {%- endif %}
  </p>
</div>

## Rust 实现 `fnet`

- **完整覆盖**：`rust/` Cargo workspace 实现 `fnet`，覆盖全部 **57 个复选框功能**、
  9 个 `protocols.*` 处理器与 7 个额外处理器（共 73 个已注册 handler），WebUI、CLI、
  MCP（17 个工具，含跟随流、文本解码、统计、日志读取、产物读取、拓扑与标注读写）、PCAP-over-IP 与实时抓包均为 Rust 原生实现。
- **更快**：10 MB 抓包 `checkBox_10` / 组合 30 / 31 ms，100 MB 抓包
  `checkBox_10` / 组合 43 / 44 ms（原生流式 pcap 扫描 + UDP 预检细化 + 跳过
  不必要的 tshark 探测，210 findings，RSS 14–15 MB），64 MB 日志 4 项功能
  194 ms、含日志关联 5 项 203 ms（峰值 RSS 168 / 170 MB）；`--all` 暖态、功能并行调度、日志热点优化、
  tshark 缓存/查询合并与 WebUI 缓存/流式进一步降低多特征与大响应耗时；L4 把合成
  10 MB `--all` 暖态降到 231 ms / 302 MB（耗时 -38%、RSS -51%），M2 审计命令
  单遍扫描把日志关联 5 项从 498 ms 降到 271 ms，R 波日志/审计热点优化（`memchr`
  流式切行、字段单遍统计与审计扫描并行）进一步降到 193 / 206 ms；T 波日志内存优化
  （`FieldMap` 紧凑存储与 summary 单趟在线聚合）把峰值 RSS 从 187 MB 降到
  168 / 170 MB（-10.1% / -8.9%）；X 波冷启动跳过 `tshark -G fields` 字段表预加载
  （非法字段按需识别并缓存），`http_ntlm.pcap --preset web` 冷启动 560→228 ms（2.46x）、
  单 `checkBox_10` 464→88 ms（5.27x）、暖态 57→26 ms；Y 波在小抓包重叠协议探测与
  字段/导出查询、预剔除旧 NTLM 字段、HTTP 超集派生 request/response 并并发 SQL 请求
  响应，`--preset web` 冷启动 246→190 ms（PM 复测 219→167 ms）、`checkBox_39` 201→81 ms、
  SQL 26/46 210→91 ms、`checkBox_32` 147→85 ms；Z 波让 probe 判缺协议时立即终止
  speculative 查询且不写缓存，无明文 web 标记的小抓包改用 probe-first 串行，冷
  `http_ntlm --preset web` 相对 pre-Y3 262→181 ms（-30.9%），DNS/TLS 缺协议回退恢复
  基线（tshark 调用 3/4→1/2）；静态资源 gzip 有界缓存把
  `app.js` 压缩响应从 10 ms 降到 0.12 ms。
- **可验证**：`cargo test --workspace --locked` 787 项测试通过；CI 在 Linux 运行
  全量测试、release 构建、CLI 冒烟与 Docker 镜像冒烟，macOS arm64 / Windows
  x86_64 做跨平台构建冒烟；标签或手动触发发布多平台归档与 GitHub Release。
- **怎么用**：见 [Rust 加速版]({{ '/manual/rust/' | relative_url }}) 与
  [安装与启动]({{ '/manual/install/' | relative_url }})；功能覆盖、性能数据与
  剩余注意事项也在教程中列出。

## 功能亮点

- **文本日志直接分析**：`.log` / `.txt` / `.jsonl` / `.csv` 可直接作为输入，内置解析器
  识别 Ceph、syslog、sshd、Apache 与通用 KV 等格式，日志分析分类（5 项功能）输出
  概览时间线、实体画像、失败异常与 IOC/敏感信息，不依赖 tshark。
- **协议与取证**：Redis、MongoDB、PostgreSQL、LDAP、SMB2/3、SSH、WebSocket 与
  HTTP/2 深层解析；NTLM/Kerberos/WinRM、Cobalt Strike、Sliver 与 Meterpreter 识别解密；
  SMB 加密链路智能串联与 NTLM 离线验证；Modbus 寄存器隐写、S7comm、IEC 104、MQTT、
  MMS、OMRON、GOOSE；TLS/QUIC/RDP、USB、Wi-Fi 与蓝牙。
- **OpenSSL 加密文件深度分析**：支持 `Salted__`/Base64、`-md`、PBKDF2/`-iter`/
  `-saltlen`、显式 `-S`、`-K/-iv`、外层/内层 zlib，以及 AES-128/192/256 的
  CBC/CTR/ECB 解密；命中时给出编码、salt、cipher、KDF、摘要、迭代数与 flag 细节。
- **结果可交付**：findings 支持人工标注、误报标记与批量标注，报告三格式同步渲染，任务可暂停/
  续跑与对比；`--json`、`--rules`、`--compare`、`--mcp`、`--pcap-over-ip` 便于自动化；
  WebUI 采用现代石墨视觉重设计（电光蓝强调色、毛玻璃顶栏、胶囊标签与等宽日志控制台），
  支持 6 个场景预设一键切换、内置示例抓包/日志一键体验、每功能耗时“运行诊断”面板
  （状态汇总、最慢高亮、复制摘要与 JSON/CSV 导出）、
  命令面板（`Ctrl/Cmd+Shift+P`，补全菜单动作/匹配高亮/Home/End/PageUp/PageDown/最近使用分组）
  与设置菜单“存储与清理”（含未引用上传清理、宽限期保护与复制路径）、
  完整中英文界面、五套高对比配色、键盘操作与快捷键帮助、findings 虚拟滚动、
  标注筛选与批量标注、配置导入导出、文本工具文件读写、纯前端 JWT 解码与 HS*/RS* 签名校验、日志分页窗口与全量导出、gzip 压缩与安全
  响应头/ETag 缓存、实时抓包与批量队列；CLI `--preset`/`--list-presets` 与 WebUI 共用预设，`--compare` 与 WebUI 对比弹窗均支持 text/json/csv/html/markdown 输出与下载，
  对比弹窗还支持互换基准/目标与全部/仅新增/仅消失/共有筛选，
  `--list-features`/`--list-tools`/`--doctor` 支持 `--json` 机器可读输出。

<p class="shot">
  <img src="{{ '/assets/images/webui.webp' | relative_url }}?v={{ site.time | date: '%Y%m%d%H%M%S' }}"
       alt="Fnet WebUI：左侧场景预设与内置示例，右侧分析日志与运行诊断">
</p>
<p class="shot-caption">真实界面截图：石墨（暖夜）主题下的主界面（场景预设、内置示例与运行诊断）</p>

## 为什么用它

<div class="feature-grid why-grid">
  <div class="card">
    <h3>一条命令，本地可用</h3>
    <p><code>fnet</code> 构建后即可运行，无数据库、无云端，断网也能分析。</p>
  </div>
  <div class="card">
    <h3>按赛题组织功能</h3>
    <p>57 个分析功能分成 14 类，并提供 Web / 凭据 / C2 / 工控 / 日志 / 全量 6 个场景预设一键切换；内置示例抓包与日志可直接体验。</p>
  </div>
  <div class="card">
    <h3>结果能带走</h3>
    <p>凭据、哈希、flag、导出文件汇总成可排序表格，可导出 CSV 与 Markdown / HTML 报告。</p>
  </div>
  <div class="card">
    <h3>大包与长任务</h3>
    <p>Rust 原生流式 pcap 扫描与日志解析缓存提速大文件，流式上传控制内存；任务可暂停/续跑。</p>
  </div>
  <div class="card">
    <h3>可复盘、可对比</h3>
    <p>任务历史一键重跑，对比两个任务的 findings diff；实时抓包后直接送入分析。</p>
  </div>
  <div class="card">
    <h3>可编程</h3>
    <p><code>--json</code> 输出任务与 findings，<code>--rules</code> 导入正则/YARA 子集，
       <code>--compare</code> 与 WebUI 共用同一实现。</p>
  </div>
</div>

## 三分钟上手

<ol class="steps">
  <li>
    <strong>装依赖</strong>：Rust stable 工具链与 <code>tshark</code>。
    <pre><code>sudo apt install tshark        # Debian / Ubuntu
brew install wireshark         # macOS
# 另需 Rust stable：https://rustup.rs</code></pre>
  </li>
  <li>
    <strong>构建并启动 WebUI</strong>：
    <pre><code>git clone https://github.com/fyfhcgch/Fnet
cd Fnet
cd rust &amp;&amp; cargo build --release &amp;&amp; cd ..
./rust/target/release/fnet</code></pre>
    浏览器会自动打开 <code>http://127.0.0.1:8765</code>。请从仓库根目录运行
    <code>fnet</code>（或设置 <code>FNET_ASSETS=$PWD/rust/assets</code>）以找到
    <code>rust/assets</code> 与 <code>rust/webui/static</code>。
  </li>
  <li>
    <strong>上传抓包或日志并运行</strong>：拖入 pcap / pcapng / 日志文件 →
    左侧勾选功能 → “开始分析”，结果与日志会实时出现在右侧。
  </li>
  <li>
    <strong>拿走结论</strong>：在“分析结果”页筛选、复制或导出 CSV，或从“产出文件”
    下载报告与还原的文件。
  </li>
</ol>

<p class="note">
  <strong>无界面也能用：</strong>
  <code>./rust/target/release/fnet -C capture.pcapng --features checkBox_10,webshell.decrypt</code>，
  结果与报告路径会直接打印在终端。详见<a href="{{ '/manual/cli/' | relative_url }}">命令行手册</a>。
</p>

## 跟着实战走

不知道先勾什么？按你的题型直接进入对应教程：

<div class="feature-grid tutorial-grid">
  <a class="card tutorial-card" href="{{ '/manual/tutorial/#find-flag' | relative_url }}">
    <h3>找 flag</h3>
    <p>默认两项、结果筛选、帧定位与深度扫描。</p>
  </a>
  <a class="card tutorial-card" href="{{ '/manual/tutorial/#web' | relative_url }}">
    <h3>Web / Webshell</h3>
    <p>HTTP 提取、下载文件、冰蝎哥斯拉与 Shiro 解密。</p>
  </a>
  <a class="card tutorial-card" href="{{ '/manual/tutorial/#tls' | relative_url }}">
    <h3>TLS 解密</h3>
    <p>上传 keylog 或私钥，继续还原 HTTP/2 与明文凭据。</p>
  </a>
  <a class="card tutorial-card" href="{{ '/manual/tutorial/#credentials' | relative_url }}">
    <h3>凭据提取</h3>
    <p>NTLM、Kerberos、WinRM 与跨协议账号关联。</p>
  </a>
</div>

## 功能一览

按场景选择，勾选后会在同一次任务里依次执行；缺失的可选工具只会让对应功能降级。

<div class="feature-grid">
  <div class="card">
    <span class="badge">5 项</span>
    <h3>日志分析</h3>
    <p>Ceph / syslog / sshd / Apache / JSONL / CSV 等文本日志：格式识别、时间线、实体失败率、异常突增与 IOC 提取，无需 tshark。</p>
  </div>
  <div class="card">
    <span class="badge">1 项</span>
    <h3>文本与关键字</h3>
    <p>flag 与自定义正则扫描，支持十六进制、Base64 / Hex / URL 编码关键词；大包按帧区间分块扫描。</p>
  </div>
  <div class="card">
    <span class="badge">2 项</span>
    <h3>HTTP / Web</h3>
    <p>请求响应配对、Cookie 与 Basic 认证，导出下载文件并计算 MD5。</p>
  </div>
  <div class="card">
    <span class="badge">1 项</span>
    <h3>Webshell / Shiro</h3>
    <p>Shiro rememberMe 自动或手动密钥解密，配合 Webshell 变体还原命令输出。</p>
  </div>
  <div class="card">
    <span class="badge">3 项</span>
    <h3>SQL 注入</h3>
    <p>布尔、时间与二分盲注的字符还原，也能从已保存的盲注日志回推内容。</p>
  </div>
  <div class="card">
    <span class="badge">4 项</span>
    <h3>C2 / 远控</h3>
    <p>Cobalt Strike beacon 解密与 WinRM 凭据还原。</p>
  </div>
  <div class="card">
    <span class="badge">4 项</span>
    <h3>认证与凭据</h3>
    <p>NTLM 哈希与 Kerberos 票据；keytab/口令/原始密钥解密、PAC 与用户时间线，输出 hashcat 格式；无 hashcat 时也可离线验证 NetNTLMv2 密码并派生 SMB 密码候选。</p>
  </div>
  <div class="card">
    <span class="badge">19 项</span>
    <h3>协议流量</h3>
    <p>TCP / UDP / DNS / ICMP / FTP / SMTP / Telnet / MySQL / ARP / GTP / LDAP / SMB / MongoDB / PostgreSQL / Redis / SSH / SNMP；DNS/ICMP 隧道重组、邮件附件、MySQL 结果集与 LOAD，数据库与 SSH 会话凭据还原、SNMP community/用户与 OID 还原；SMB 加密链路智能串联。</p>
  </div>
  <div class="card">
    <span class="badge">7 项</span>
    <h3>工控协议</h3>
    <p>Modbus、S7comm、IEC 60870-5-104、MQTT、MMS、OMRON FINS 与 GOOSE。</p>
  </div>
  <div class="card">
    <span class="badge">3 项</span>
    <h3>USB / 外设</h3>
    <p>USB HID 键盘按键与鼠标轨迹还原，以及 LEGO EV3 蓝牙数据。</p>
  </div>
  <div class="card">
    <span class="badge">2 项</span>
    <h3>无线与蓝牙</h3>
    <p>WPA/WPA2 握手与 PMKID；已知 PSK 时解密数据帧，把明文送回 HTTP/DNS/凭据分析。</p>
  </div>
  <div class="card">
    <span class="badge">2 项</span>
    <h3>TLS / 加密</h3>
    <p>keylog 与私钥解密 TLS/QUIC，继续还原 HTTP/2、WebSocket、HTTP/3 与明文凭据。</p>
  </div>
  <div class="card">
    <span class="badge">3 项</span>
    <h3>杂项</h3>
    <p>SCSI 传输数据提取与 IP ID 隐蔽信道分析。</p>
  </div>
  <div class="card">
    <span class="badge">1 项</span>
    <h3>RDP 重放</h3>
    <p>用私钥或 keylog 解密 RDP 会话并生成可回放的会话文件。</p>
  </div>
</div>

<a class="btn ghost" href="{{ '/manual/features/' | relative_url }}">查看完整功能清单与依赖</a>

## 用户教程

<ul class="manual-list">
  <li>
    <a href="{{ '/manual/install/' | relative_url }}">
      <strong>安装与启动</strong>
      <span>系统依赖、可选工具、配置目录与第一次分析</span>
    </a>
  </li>
  <li>
    <a href="{{ '/manual/tutorial/' | relative_url }}">
      <strong>实战教程</strong>
      <span>找 flag、Web 题、TLS 解密、凭据提取与批量复盘</span>
    </a>
  </li>
  <li>
    <a href="{{ '/manual/webui/' | relative_url }}">
      <strong>WebUI 使用</strong>
      <span>上传进度、暂停/继续、语言切换、任务对比、实时抓包、报告与历史</span>
    </a>
  </li>
  <li>
    <a href="{{ '/manual/features/' | relative_url }}">
      <strong>功能清单</strong>
      <span>57 项功能的作用、复选框编号与所需工具</span>
    </a>
  </li>
  <li>
    <a href="{{ '/manual/cli/' | relative_url }}">
      <strong>命令行</strong>
      <span>JSON 输出、规则、分片、续跑、任务对比与批处理</span>
    </a>
  </li>
  <li>
    <a href="{{ '/manual/rust/' | relative_url }}">
      <strong>Rust 加速版</strong>
      <span>构建 fnet、功能覆盖、测试、性能基准与已知差异</span>
    </a>
  </li>
  <li>
    <a href="{{ '/manual/faq/' | relative_url }}">
      <strong>常见问题</strong>
      <span>tshark 缺失、解密无结果、大文件内存与上传</span>
    </a>
  </li>
</ul>

## 适用场景

- **CTF 流量题**：flag 扫描、隐写与编码、协议还原、Webshell 与盲注流量。
- **日志取证**：Ceph / syslog / sshd / Web 访问日志的失败统计、异常实体与 IOC 提取。
- **应急与取证**：凭据与哈希提取、文件还原、认证时间线、跨协议账号关联。
- **教学与演练**：本地跑通完整分析链路，报告可直接交付或打印成 PDF。

<p class="note">
  请仅在合法的教学、竞赛与授权测试中使用。Fnet 不会执行流量包或日志中的任何代码；
  抓包的协议解析由 <code>tshark</code> 完成，文本日志由内置解析器读取。
</p>
