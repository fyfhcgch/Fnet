# CLI 使用说明

Fnet 使用 Rust 实现 `fnet`（`rust/target/release/fnet`）。下文命令写作
`fnet`。

Fnet 除了本地 WebUI（见 [docs/WEBUI.md](WEBUI.md)），还提供三种命令行运行
模式：无界面分析、PCAP-over-IP 接入与 MCP server，共用同一套功能目录、任务管线与
报告渲染实现。

## 无界面分析（`-C`）

```bash
fnet -C capture.pcapng                          # 默认勾选项
fnet -C access.log                              # 日志默认 5 项
fnet -C capture.pcapng --features checkBox_10,http.extract
fnet -C capture.pcapng --preset web             # 应用场景预设（web/creds/c2/ics/logs/full）
fnet --list-presets                             # 列出 6 个场景预设（支持 --json）
fnet -C capture.pcapng --json                   # 机器可读输出
```

`-C` 的输入既可以是 pcap/pcapng 抓包，也可以是 `.log`/`.txt`/`.out`/`.jsonl`/
`.ndjson`/`.json`/`.csv`/`.tsv` 文本日志。日志任务使用内置解析器并默认选中
“日志分析”分类的 5 项功能，不依赖 `tshark`。

`--preset <ID>` 会展开为对应场景预设的复选框集合；与 `--features` 同用时取并集
（预设在前），`--all` 仍全选；`--list-presets` 列出预设（搭配 `--json` 输出结构化
结果），WebUI 启动预选、MCP 与 PCAP-over-IP 默认功能同样支持 `--preset`。

完整参数见 `fnet --help` 与 README 的「无界面分析」一节；
`--shards N` 对标记 `shardable` 的功能（当前为 `text_scan.keyword_scan`）按帧区间
真正并行执行，其他跨帧关联/流重组/解密处理器保持整包；`--resume` 断点续跑与分片
实现见 [docs/ARCHITECTURE.md](ARCHITECTURE.md)。

## tshark 结果缓存

tshark 字段提取按「命令 + 抓包大小/mtime」缓存成 TSV，默认上限 **512 MB /
14 天**，超出后按最近最少使用淘汰（命中时会刷新访问时间，常用条目不会被误删）。
上限可用 `config.ini` 的 `tshark_cache_max_mb` / `tshark_cache_ttl_days` 调整，
填 `0` 关闭对应限制；也可以随时手动清理：

```bash
fnet --clean-cache
```

缓存只影响速度，删掉不会丢任何分析结果。WebUI 的“设置 → 存储与清理…”也可查看
占用并清理 tshark 缓存、已完成任务与未引用上传文件（接口 `GET /api/maintenance`、
`POST /api/maintenance/clean`；上传清理默认保护最近 600 秒内修改的文件，可用
`config.ini` 的 `[config] maintenance_upload_grace_secs` 调整或设 0 关闭，详见
[docs/WEBUI.md](WEBUI.md)）。

冷启动字段校验采用惰性策略：不再预先执行 `tshark -G fields` 加载完整字段表，而是
直接执行查询；tshark 因非法字段失败时从 stderr 识别字段名并剔除重试，非法字段
缓存到 `cache/tshark/invalid_fields_<hash>.txt`（仅当无法识别时回退 `-G fields`）。
因此新 `FNET_HOME` 的小抓包首次查询无需承担约 340 ms 字段表开销，结果与缓存 key 不变。

Y 波继续压缩小抓包冷启动：≤8MiB 抓包允许最多 2 个字段/导出查询与 `io,phs`
协议探测并发（缺协议时丢弃查询输出并保留原跳过日志；大抓包仍串行）；现代 tshark
已移除的 NTLMSSP 字段在首次查询前剔除并写入 invalid 缓存；`http` 超集同时派生
`http.request`/`http.response`，SQL 请求/响应查询并发执行。`http_ntlm.pcap --preset web`
冷启动约 246→190 ms（PM 复测 219→167 ms）、`checkBox_39` 201→81 ms、SQL 26/46
210→91 ms、`checkBox_32` 147→85 ms。Z 波进一步让 probe 判缺协议时立即终止
speculative 查询且不写缓存，并对无明文 web 标记的小抓包 web/ntlm/smb 过滤改用
probe-first 串行：`http_ntlm --preset web` 相对 pre-Y3 262→181 ms（-30.9%，Y3
基线噪声内），`dns_arp_icmp`/`tls_deep` 缺协议回退恢复基线（tshark 调用 3/4→1/2）；
HTTP/3 或 keylog 解密等无明文标记场景仅少 overlap 收益，结果不变。

### 单任务内存缓存与协议前置短路

每个分析任务还会持有一份**仅限本任务**的 tshark 结果内存缓存：同一任务内多个
功能（以及 `--shards` 分片、同进程 `--resume` 续跑）查询相同的抓包、字段、
display filter、额外选项和解析上限时直接复用已解析的行，不再重复启动
tshark。缓存按字节和条目数做 LRU 限制（默认 **32 MB / 256 条**，单条结果
超过上限时直接不缓存），不同任务、不同抓包或抓包文件发生变化时不会串用；
任务结束、取消或异常终止后释放，暂停的任务保留到同进程续跑完成。取消事件
触发时不会返回缓存结果，也不会写入缓存。

`tshark_cache=0` **只关闭磁盘 TSV 缓存**，单任务内存缓存仍然开启——它只是
同一任务内相同查询的去重，不跨任务、不落盘，不会引入陈旧结果。内存缓存可用
`config.ini` 的 `[config]` 项 `tshark_mem_cache = 0` 关闭（默认 `1`），
`tshark_mem_cache_max_mb` 可调整内存上限（默认 `32` MB）。

跨任务还有进程级有界缓存：tshark 查询/字段投影缓存（默认 **64 项 / 160 MiB**）
与 TCP 流重组缓存（默认 **8 项 / 192 MiB**），按抓包身份、tshark 路径与过滤器
区分，抓包变化时不会串用。并发由 `feature_parallelism` 与
`tshark_max_concurrency` 控制（默认 `0` = 自动 `min(CPU, 8)`）；单个任务内
多个功能可并行调度，暂停时不再认领新功能，`tshark` 调用经全局 limiter 限流。

多协议抓包分析前会先用一次 `tshark -r <pcap> -q -z io,phs` 探测抓包中实际
出现的协议集合（同一任务内只探测一次）。当某个 display filter 正向要求的
协议全部不存在时，直接返回空结果并记录“抓包中未出现 XXX 协议，跳过”，不再
启动 tshark；`--export-objects` 对明显不存在的协议同样跳过。取反表达式、无法
可靠解析的过滤器、带额外 tshark 选项的查询以及探测失败的情况都不会短路，
因此结果集与不短路时一致。可用 `config.ini` 的 `[config]` 项
`tshark_protocol_prefilter = 0` 关闭该优化（默认 `1`）。

## 实时抓包与 PCAP-over-IP

WebUI 工具栏的「实时抓包」由 tshark 直接抓网卡并写入 `<cache>/live/`
（详见 [docs/WEBUI.md](WEBUI.md)）；当流量来自另一台机器或另一个工具时，
可以用 PCAP-over-IP 接收字节流，二者最终都进入同一条任务管线。

### 启动监听

```bash
fnet --pcap-over-ip 18000                       # 监听 127.0.0.1:18000
fnet --pcap-over-ip 18000 --features checkBox_10,webshell.decrypt
fnet --pcap-over-ip 18000 --host 0.0.0.0        # 明确放开监听地址
```

* 第一个位置参数之外的 `PORT` 是必填的端口号；监听地址默认
  `127.0.0.1`，可用 `--host` 或 `config.ini` 的 `[config] host` 覆盖。
* `--features` / `--all` / `--param` / `--shards` 决定每个收到流量包的
  任务配置；缺省为全部默认勾选项。
* 启动后日志打印实际监听地址（`port` 传 0 时会回填系统分配的端口）。

### 客户端用法

服务器按全局头魔数识别 pcap / pcapng（含纳秒变体），客户端把**完整文件的
全部字节**写入 socket 后关闭连接即可，一个连接对应一个流量包：

```bash
# 抓包的同时把字节流灌给 Fnet
sudo tcpdump -i eth0 -w - 'tcp port 443' | nc 127.0.0.1 18000

# 已有文件直接发送
cat capture.pcapng | nc 127.0.0.1 18000

# Windows（nmap 自带的 ncat）
ncat --send-only 127.0.0.1 18000 < capture.pcap
```

Node.js 客户端示例：

```js
const fs = require("fs");
const net = require("net");
const sock = net.createConnection(18000, "127.0.0.1", () => {
  sock.end(fs.readFileSync("capture.pcapng")); // 写完直接关闭，触发服务端分析
});
```

与 tulip、pkappa2 等 A&D CTF 工具的 PCAP-over-IP 输出兼容：把 Fnet 的
监听地址填入它们的 pcap 推送配置即可。

### 落盘与任务管线

连接关闭后，字节流按端序重组校验并落盘到
`<cache>/pcap-over-ip/pcapoip-<时间戳>-<随机>.pcap[ng]`（路径全部来自
`fnet-core::paths`，`FNET_HOME` 可整体重定位），随后通过 `JobManager.submit`
创建分析任务——与 WebUI 上传、CLI `-C` 走完全相同的管线：日志、
`findings.json` / `findings.csv` 与三份报告都写入该任务的输出目录。
Ctrl+C 退出监听时会逐个打印已完成任务的状态与输出目录；被中断的任务可以
用 `fnet --resume <job-id>` 继续跑。

### 安全默认

* **只绑回环**：默认监听 `127.0.0.1`，绝不默认 `0.0.0.0`；需要远程接收时
  必须用 `--host` 显式放开，并自行评估网络环境。
* **无鉴权**：监听端口没有 token 校验，能连上就能提交任务，不要在不可信
  网络中暴露。
* **资源限制**：魔数不识别的流立即拒绝；单连接默认 512 MiB 上限，接收
  超时 600 秒，防止连接把内存或线程拖垮。
* 收到的流量包与 WebUI 上传的文件同等对待：只被解析、不会被执行，其他
  输入处理约定见 [docs/SECURITY.md](SECURITY.md)。

## MCP server 模式

`--mcp` 把 Fnet 的分析能力暴露为
[MCP](https://modelcontextprotocol.io)（Model Context Protocol）工具，供
Claude Desktop、Claude Code 或任何支持 stdio transport 的 LLM 客户端调用。

### 启动

```bash
fnet --mcp                  # 纯 stdio 服务，等待 JSON-RPC
fnet --mcp capture.pcapng   # 预载默认抓包或日志，analyze 可省略 pcap_path
fnet --mcp --features checkBox_10,webshell.decrypt   # 预设默认功能集
```

协议要点（与主流 MCP 客户端的 stdio transport 一致）：

* **行分隔 JSON-RPC 2.0**：每条请求/响应占一行 UTF-8 JSON，以 `\n` 结尾；
  服务器逐行读 stdin，处理完立即写一行响应到 stdout 并 flush。
* **stdout 只承载协议消息**，所有日志一律写到 stderr（前缀 `[fnet-mcp]`）。
* 支持 `initialize`（协议版本 `2024-11-05`）、`ping`、`tools/list` 与
  `tools/call`；通知（无 `id` 的消息）一律不回包。
* 一次只服务一个客户端：stdio 由客户端进程直接托管，不需要端口与 token。

### 暴露的工具

| 工具             | 用途                                       | 入参 |
| ---------------- | ------------------------------------------ | ---- |
| `list_features`  | 列出全部功能（复选框 id、handler、标题、分类、是否默认勾选），用于先选功能再分析 | 无 |
| `analyze`        | 同步运行一次分析任务并等待结束，返回 findings 摘要、统计与报告路径 | `pcap_path`（抓包或日志路径；缺省用启动时预载的文件）、`features`（复选框 id 或 handler 名数组）、`params`（功能参数对象，如 `{"wifi_psk": "..."}`）、`shards`（帧区间分片数，默认 1） |
| `get_findings`   | 按任务 id（缺省最近一次任务）查询结构化结果 | `job_id`、`kind`（按类别过滤）、`query`（文本过滤）、`level`（info/warn/error）、`limit`（默认 5000） |
| `get_packet`     | 返回某帧详情与前后帧上下文（对应 WebUI 的帧链接视图） | `frame`（必填）、`job_id`、`context`（前后各取多少帧，默认 2，最大 20） |
| `compare_jobs`   | 对比两个任务的 findings（target 相对 base），返回新增/消失/共有条目与类别统计；字段与 `GET /api/compare` 一致 | `base`、`target`（任务 id，必填）、`limit`（每类最多返回条数，默认 5000） |
| `get_report`     | 返回任务报告文本（默认 markdown），支持自选章节；超出上限时截断并返回完整报告路径 | `job_id`（缺省最近一次任务）、`format`（`markdown`/`html`/`txt`，默认 `markdown`）、`sections`（章节名逗号分隔字符串或数组，缺省为默认章节；`txt` 为原始 `report.txt`，会忽略章节）、`max_chars`（返回文本上限，默认 200000，上限 8388608） |
| `resume_job`     | 恢复已暂停/中断的任务并等待结束（超时语义与 `analyze` 相同：返回 `status: "running"`）；不可恢复或不存在时返回明确错误 | `job_id`（缺省最近一次任务） |
| `list_jobs`      | 列出任务历史（按创建时间倒序，包含磁盘上的历史任务） | `limit`（最多返回条数，默认 20，最大 200） |
| `get_stats`      | 返回任务统计结果（与 `POST /api/action {action:"stats"}` 一致）：抓包支持 `ports`/`http_uri`/`ip`/`hierarchy`/`timeline`/`topology`/`protocol`/`timeline_packets`，日志支持 `timeline`/`hierarchy`/`ip`/`entities`/`topology`/`protocol`/`timeline_packets` | `sub`（必填）、`job_id`（缺省最近一次任务）、`buckets`、`limit`、`protocol`、`start`、`end`、`dimension`、`success_regex`、`fail_regex`、`subnet_prefix` |
| `get_log`        | 读取任务日志（与 `GET /api/log`、`/api/jobs/<id>` 同源，支持 `since` 增量、级别/文本过滤与分页） | `job_id`（缺省最近一次任务）、`since`（默认 0，返回 `seq > since`）、`limit`（默认 200，最大 5000）、`level`（`debug`/`info`/`warn`/`error`）、`query`（大小写不敏感子串，支持中文） |
| `list_artifacts` | 列出任务产出文件（与 WebUI/API 产出语义一致，返回名称、相对路径与大小） | `job_id`（缺省最近一次任务） |
| `get_artifact`   | 读取任务产出文件内容（`auto` 可打印 UTF-8 返回 text，否则 base64；严格校验相对路径并拒绝路径穿越/符号链接越界） | `job_id`（缺省最近一次任务）、`path`（必填，任务产出目录内相对路径）、`encoding`（`auto`/`text`/`base64`，默认 `auto`）、`max_bytes`（默认 1 MiB，最大 8 MiB，超限截断并标注 `truncated`） |
| `decode`         | 解码文本中的常见编码（对应 `POST /api/decode`）；默认 auto 返回全部候选与 flags，也可指定单一 mode | `text`（必填，最多 2 MiB UTF-8 字节）、`mode`（可选：`auto`/`base64`/`base32`/`hex`/`url`/`rot13`/`gbk`/`gzip`/`zlib`，默认 `auto`） |
| `get_topology`   | 返回任务端点拓扑（与 `GET /api/topology` 一致：`nodes`/`links`/`text`） | `job_id`（缺省最近一次任务） |
| `get_annotations` | 读取任务的人工标注（与 `GET /api/annotations` 一致，按 seq 索引） | `job_id`（缺省最近一次任务） |
| `set_annotation` | 设置或清除某条结果的标注（与 `POST /api/annotations` 共用校验、落盘与报告刷新） | `job_id`（可选）、`seq`（必填正整数）、`status`（`confirmed`/`false_positive`/`starred`/空清除）、`note`（可选字符串） |

`analyze` 返回的 `job_id`、报告路径与 `findings` 摘要可以直接喂给
`get_findings` / `get_packet` / `get_report` / `compare_jobs` / `resume_job`
等工具做追问；报告与产出文件路径均在任务输出目录
`~/.cache/fnet/jobs/<job-id>/` 下（`FNET_HOME` 重定位规则同 CLI）。

`get_report` 的 `sections` 可选值：`summary`（概要）、`features`（功能清单）、
`findings`（关键发现）、`timeline`（时间线）、`iocs`（IOC 指标）、`attack`
（ATT&CK 映射）、`log`（完整日志）、`artifacts`（产出文件）、`params`
（分析参数）。报告超过 `max_chars` 时，返回的 `content` 只保留前缀，并在
`truncated` / `truncation_note` / `report_path` 中说明截断情况与完整文件位置。

`compare_jobs` 返回与 `GET /api/compare` 相同的字段：`base`、`target`、
`base_name`、`target_name`、`added`、`removed`、`common`、`counts`、`kinds`
与 `truncated`。`resume_job` 的返回结构与 `analyze` 一致（`job_id`、`status`、
`findings`、`report` 等）；任务已暂停或来自上次中断（`job.json` 状态为
`paused`/`interrupted`）时可直接恢复，已完成、运行中或不存在时会返回
`isError: true` 及原因。

示例（行分隔 JSON-RPC，每行一条）：

```json
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"compare_jobs","arguments":{"base":"<base-job-id>","target":"<target-job-id>"}}}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_report","arguments":{"job_id":"<job-id>","format":"markdown","sections":"summary,findings","max_chars":50000}}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"resume_job","arguments":{"job_id":"<job-id>"}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"list_jobs","arguments":{"limit":10}}}
```

### 安全注意

* **无 token、无网络面**：stdio 传输没有 HTTP 层，通信只发生在 fnet 与
  启动它的客户端进程之间；不要把 stdio 接到多个客户端共享的管道上。
* **路径约定**：输入路径只来自 MCP 调用参数或启动 `--mcp` 时的位置参数，
  服务器不写死任何绝对路径；输出目录走 `fnet-core::paths` / `JobManager` 的既有
  机制。客户端能传任意可读路径，等于把本机读权限交给 LLM——只在自己信任
  的机器上接入，敏感抓包或日志建议放在专用目录并用 `FNET_HOME` 隔离任务缓存。
* **权限对等**：MCP 客户端触发的是本机 `fnet` 进程，会以运行它的账号
  调用 tshark 等外部工具；不要在服务器或高权限账号下长期挂 `--mcp`。
* **同步阻塞**：`analyze`、`resume_job` 等任务结束才返回，大抓包或大日志会让
  这一条工具调用持续较久，客户端侧需要可接受的超时设置。

### Claude Desktop 配置示例

`claude_desktop_config.json`（菜单「开发者 → 编辑配置」）：

```json
{
  "mcpServers": {
    "fnet": {
      "command": "/path/to/Fnet/rust/target/release/fnet",
      "args": ["--mcp"],
      "env": {
        "FNET_HOME": "/tmp/fnet-mcp",
        "FNET_ASSETS": "/path/to/Fnet/rust/assets"
      }
    }
  }
}
```

Windows 下把 `command` 换成 `fnet.exe` 的绝对路径，并设置 `FNET_ASSETS`：

```json
{
  "mcpServers": {
    "fnet": {
      "command": "D:\\Fnet\\rust\\target\\release\\fnet.exe",
      "args": ["--mcp", "D:\\ctf\\wifi.pcap"],
      "env": { "FNET_ASSETS": "D:\\Fnet\\rust\\assets" }
    }
  }
}
```

其他支持 stdio MCP 的客户端（Claude Code、Cursor 等）用同样的
`command`/`args` 注册。接入后可先让模型调用 `list_features` 确认功能目录，
再按需 `analyze` → `get_findings`/`get_packet`/`get_report` 逐层下钻，或用
`compare_jobs` 对比任务、`resume_job` 续跑、`list_jobs` 查看历史。
