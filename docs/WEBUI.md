# WebUI 使用与接口

Fnet 启动后在本地开一个 HTTP 服务（默认 `http://127.0.0.1:8765`），浏览器
加载单页应用（`rust/webui/static`），所有分析通过 JSON API 驱动。后端为 Rust
`fnet-web`（`axum`），下文命令写作 `fnet`。

## 启动

```bash
fnet                     # 自动打开浏览器
fnet --no-browser        # 只启动服务
fnet --host 0.0.0.0      # 明确允许局域网访问（默认不允许）
fnet --port 9000
fnet capture.pcapng --features checkBox_10,http.extract
fnet access.log --features checkBox_61,checkBox_64
```

`--host`/`--port` 也可写在配置文件的 `[config]` 段（`host`、`port`）。
`capture.pcapng` / `access.log` 与 `--features` 会作为 `initial` 字段返回，
前端自动预选输入文件和复选框。

## 界面布局

```
┌──────────────────────────── 顶栏 ────────────────────────────┐
│ 品牌 全局搜索 文件/统计/设置/工具…菜单 tshark 徽标 语言 主题 │
├──────────┬──────────────────────────────────────────────────┤
│ 功能侧栏 │  日志 / 结果 / 产出 / 批量 / 图表 / 历史 / 文本 / 关于 │
│ 14 组    │  （胶囊 Tab 切换）                                │
│ 57 功能  │                                                  │
│ 全选/清空│  进度条 + 开始/取消按钮                            │
└──────────┴──────────────────────────────────────────────────┘
```

- **视觉风格**：现代“石墨信号台”（Graphite Signal）风格：中性石墨底 +
  电光蓝主强调色 + 薄荷绿成功色，毛玻璃 sticky 顶栏、胶囊分段标签、卡片化
  工作区（source-card / run-card / log-console）、系统字体栈（Inter/Geist/SF Pro/
  Segoe UI/Noto Sans SC 回退）与等宽日志控制台，不加载外部字体或图标资源。
- **响应式**：`>1100px` 双栏；`≤1100px` 顶栏收紧；`≤960px` 侧栏改为可
  键盘操作的抽屉、顶部菜单相对顶栏定位不溢出（390px 视口无横向滚动）；
  `≤560px` 单列、按钮全宽。
- **主题**：暖夜、暖昼、浅樱、暮玫、莓紫五套高对比配色（默认暗色为石墨底 +
  电光蓝、浅色为冷白 + 皇家蓝；英文主题名 Graphite/Daylight/Blossom/Dusk Rose/Berry；
  关键文本 ≥4.5:1、控件边框 ≥3:1），选择保存在配置与 `localStorage`；浅色主题
  自动切换 `--on-accent`，修复 flag-chip、focus ring 与浅色拓扑色板对比度。
- **全局搜索**：顶栏搜索框匹配功能名称、说明、分类
  与 handler；命中时自动展开分组并显示匹配数量，按 `Ctrl+K` 或 `/` 聚焦。
  常用功能会出现在“最近使用”快捷标签中。
- **命令面板**：按 `Ctrl/Cmd+Shift+P`、点击顶栏命令按钮或帮助菜单打开，聚合操作、
  页面导航、6 个场景预设、主题/语言切换与全部 57 个功能；操作分组已补全存储与清理、
  TLS keylog/私钥上传、保存/重载配置、导入规则、打开日志目录、下载纯文本报告、
  分离/修复/ETL、项目仓库等已有菜单动作（不包含破坏性的关闭服务）。支持关键词评分
  搜索、匹配片段安全高亮、分组展示、↑↓/Home/End/PageUp/PageDown/Enter/Esc/Tab 焦点
  陷阱、鼠标悬停/点击、最近使用记录（`fnet.commands.recent`；空查询时显示最多 5 条的
  “最近使用”独立分组并去重）与结果上限提示。功能命令会展开对应分类、滚动定位并高亮
  目标功能，同时刷新勾选计数；主题/语言命令显示当前状态，弹窗支持中英文与 390px
  响应式，并提供 `prefers-reduced-motion` 降级。
- **场景预设**：侧栏功能列表上方渲染 `GET /api/meta` 的 `presets` 胶囊条
  （Web 攻击排查、凭据与横向移动、C2 与远控、工控与物联、日志审计、全量深度分析，
  共 6 个，含中英文标题/说明与功能数徽标）。点击预设会精确替换勾选、展开对应分类、
  刷新计数与最近使用并 toast 提示；当前勾选与某预设完全一致时高亮，手动增减后自动
  取消高亮。CLI `--preset` 与 `--list-presets` 共用同一份 Rust 注册表。
- **内置示例**：拖拽区提供「没有样本？试试内置示例」卡片，读取 `GET /api/meta` 的
  `samples`（随 `rust/assets/samples` 打包的示例抓包与示例日志）。点击按钮会填入
  服务端路径、按示例建议的 features 替换勾选并直接开始分析，运行中/上传中/示例不可用
  时给出安全提示；适合首次体验与演示。
- **运行诊断**：任务完成后在分析日志页显示可折叠「运行诊断」卡片，读取 job JSON 的
  `feature_timings`（每个功能毫秒耗时，key 与 `feature_status` 一致）与 `feature_status`，
  按耗时降序列出功能名称、状态、耗时和相对耗时横条，并显示功能数与总耗时、状态汇总
  chip（完成/失败/跳过/其他）与最慢功能高亮（并列均标记）；支持“复制诊断”摘要、
  下载 JSON 与 CSV（JSON 字段 `job_id`/`job_name`/`generated_at`/`total_ms`/
  `feature_count`/`status_counts`/`slowest`/`features`，CSV 表头
  `checkbox,title,status,ms`，RFC4180 转义 + CRLF，文件名
  `fnet-diagnostics-<jobid>.json/.csv`），复制走 clipboard + execCommand fallback
  并带成功/失败 toast；旧任务无 timing 时自动隐藏导出按钮，轮询更新、任务切换与
  中英文切换时同步刷新，忙碌时禁用并恢复焦点。
- **语言切换**：顶栏下拉框切换中文 / English，覆盖菜单、设置、toast、结果表、
  历史、批量、图表、主题名与 aria/title/placeholder；日志、finding 证据与报告
  正文保持中文，语言选择写入配置并持久化。
- **键盘与可访问性**：顶栏菜单支持 Enter/Space 打开与方向键/Home/End/Esc 导航；
  弹窗与移动抽屉有焦点陷阱、`inert` 与关闭焦点归还；findings 表头支持
  Enter/Space 排序并维护 `aria-sort`，全选支持 `indeterminate`；时间线 SVG 为
  `listbox`/`option` + `aria-activedescendant` + live region：左右键选桶、Enter/
  空格下钻数据包，缩放后方向键平移、Shift+方向键选桶，`+`/`-`/`0`/`Home`/Esc
  缩放/重置，并保留拖拽框选与双击重置；拓扑节点可键盘下钻；全局快捷键
  `Ctrl/Cmd+Shift+P` 打开命令面板、`Ctrl+K` 搜索、`Ctrl+Enter` 开始分析、`?` 打开快捷键帮助（帮助菜单也有“快捷键”入口，
  弹窗复用焦点陷阱与焦点归还）、`Esc` 关闭弹窗/取消拖拽或取消时间线框选。
- **前端性能与状态保持**：日志过滤正则/高亮器单次编译，日志区分页窗口（每页
  最多 1000 行）+ 分批渲染 + 新日志/阅读位置保护，支持加载更早/回到最新与全量
  复制/导出；findings 过滤/排序缓存并按虚拟滚动只渲染可视行；切换标签页保留
  筛选、页码、选择与滚动位置；大 Flag 场景 Flag 汇总条内部滚动。
- **安全头与缓存**：所有响应带 `X-Content-Type-Options`、`Referrer-Policy`、
  `X-Frame-Options`、`Permissions-Policy`、`Cross-Origin-Resource-Policy: same-origin`、
  `Cross-Origin-Opener-Policy: same-origin`、`X-Permitted-Cross-Domain-Policies: none`；`/api/*` 与首页 `Cache-Control:
  no-store`；`/static/*` 与 `/favicon.ico` 使用 `no-cache` + ETag（`If-None-Match`
  返回 304）；客户端 `Accept-Encoding` 允许时，静态资源与 ≥1 KiB 的 JSON API
  响应使用 gzip 压缩（`Content-Encoding: gzip`、`Vary: Accept-Encoding`，gzip
  使用独立的 `-gzip` ETag 避免跨编码 304；流式响应、小响应、错误与二进制下载不压缩）；
  静态资源按路径缓存 identity/gzip 字节与元数据（最多 32 条 / 8 MiB LRU，文件
  mtime/len 变化自动失效），命中缓存后无需重复读文件/压缩，`If-None-Match` 可直接
  返回 304；CSP 含 `frame-ancestors 'none'`。
- **Host/Origin 防护**：回环绑定仅允许 `localhost`/`127.0.0.1`/`[::1]`（可带端口），
  拒绝 `evil.com` 等 Host 以阻断 DNS rebinding；非 GET 写请求的 Origin 必须与
  Host 一致并拒绝 `Sec-Fetch-Site: cross-site`。非回环绑定默认兼容任意 Host，
  可用 `config.ini` 的 `allowed_hosts` 配置精确白名单（回环绑定下为追加项）。
- **跟随流**：帧上下文弹窗提供“跟随流”，调用 `GET /api/stream` 定位并展示该帧
  所属 TCP/UDP 流（ASCII 文本 / Raw 十六进制、协议与流编号、截断提示、复制与
  下载）；流内容上限 4 MiB，超时与错误给出中文提示。
- **上传进度与取消**：大文件上传使用 `XMLHttpRequest.upload.onprogress`
  显示百分比，按 `Esc` 或再次选择文件可中止，服务端会清理未完成的临时文件。
- **暂停 / 继续**：运行中可点击“暂停”，任务在当前功能结束后停在功能边界并
  保留 `job.json` 中的完成状态；点击“继续”或 `--resume <job-id>` 从断点续跑。
- **任务对比**：“任务历史”里的“对比两个任务”选择基准与目标任务，调用
  `/api/compare` 展示新增/消失/共有分组与摘要，可复制摘要或下载 CSV/HTML/Markdown
  对比报告（HTML 自包含、转义全部内容并带严格 CSP；Markdown 导出带任务 ID、
  类别统计与新增/消失/共有分组）；弹窗支持“互换基准/目标”立即重新对比与
  全部/仅新增/仅消失/共有客户端筛选（显示匹配条数/空态，重新对比或关闭重开重置为全部，
  请求中禁用控件防竞态）；导出与 WebUI 弹窗均展示凭据、哈希、flag 等结构化结果。
- **配置导出/导入**：“设置 → 导出配置…”先提示配置可能包含口令/密钥/路径等敏感
  信息，确认后调用 `GET /api/config` 下载带格式标识与导出时间的 JSON 快照
  （`config`/`paths`/`plugins`）；“设置 → 导入配置…”选择不超过 1 MiB 的 JSON
  文件，校验仅接受 `config`/`paths`/`plugins` 节对象（拒绝未知节、非对象节、嵌套
  值与空配置），预览节/键数量与覆盖警告后按 `config → paths → plugins` 逐节
  `POST /api/config` 保存；部分失败会报告成功/失败节数与原因，成功后刷新界面
  设置与主题/语言，敏感值不写入本地存储。
- **存储与清理**：设置菜单“存储与清理…”调用 `GET /api/maintenance` 显示 tshark 缓存、
  任务目录与上传临时文件占用/路径，以及任务总数/可清理/活跃数与上传可清理数量；
  可调用 `POST /api/maintenance/clean` 清理 `tshark_cache`、`completed_jobs`
  （done/error/cancelled，保留 queued/running/paused，并同步清理任务管理器内存、
  历史与缓存）或 `uploads`（仅删除未被任何任务引用的上传普通文件，保留任务引用、
  `.part` 与符号链接，不触碰 keys/rules/tshark/任务目录；活跃任务不阻塞 uploads 清理；
  同请求含 completed_jobs 时先删任务再计算引用）。上传清理默认保留最近 600 秒内修改的
  文件（`[config] maintenance_upload_grace_secs` 可调，0 关闭宽限期；mtime 不可读或
  位于未来的文件保守保护），`uploads` 额外返回 `recent`/`recent_bytes`/`grace_secs`，
  清理响应额外返回 `files_skipped_recent`；弹窗展示宽限期说明、受保护数量与大小、
  仅剩受保护文件时的禁用态，并在 tshark 缓存/任务目录/上传目录区块提供“复制路径”
  按钮（clipboard + execCommand fallback 与 toast）。有活跃任务
  （queued/running/paused/interrupted）时前端禁用 tshark 清理，后端在 queued/running
  期间返回 409；未知 target 返回 400；两步确认、空态禁用、错误/重试提示、刷新占用与
  焦点归还，中英文与 390px 响应式。
- **自定义规则**：“设置 → 自定义规则…”导入 YARA 子集或逐行正则规则文件，
  支持前后向断言与反向引用（`fancy-regex` 兼容层），命中结果写入 findings 的
  “自定义规则”类别并进入报告；路径保存为 `paths.rules_file`，CLI 也可用
  `--rules` 临时覆盖。
- **实时抓包**：工具栏“实时抓包”选择网卡与 BPF 过滤器，通过 tshark 写入
  `<cache>/live/`；停止后可直接把结果提交给当前勾选的功能进行分析。
- **任务历史**：完成的任务写入 `~/.cache/fnet/jobs/<id>/job.json`，可在
  “任务历史”页回看报告（复制报告/下载 HTML/Markdown）、一键重跑或删除；工具栏
  支持按任务名/ID/功能/参数搜索、按功能与状态过滤、按最新/最早/名称/结果数
  排序、显示匹配计数与空态/清除筛选，删除与刷新保留过滤；进程异常退出时未完成
  任务标记为“已中断”。历史参数保存在本机缓存目录，不要在不信任的机器上分析含敏感
  凭据的抓包或日志。
- **日志**：按级别（info/good/warn/error/debug）与关键字过滤，支持复制、
  高亮 flag/哈希/URL、自动滚动。日志与分析结果表格里的“帧 N”可以点击：
  弹窗展示该帧摘要、前后文帧与 `tshark -V` 解码详情，可跟随所属 TCP/UDP 流
  （ASCII / Raw 十六进制、复制/下载），并可导出上下文
  pcapng 片段或交给本机 Wireshark 打开。
- **分析结果**：凭据、哈希、flag、导出的文件等会进入可排序表格；支持按
  类别/级别筛选、关键字搜索、点击表头排序、分页与每页条数、列显示/隐藏
  （保存在浏览器本地）、复制本页/选中行、按帧号跳转与 CSV/JSON 导出（均为整
  任务全量口径，不随当前筛选/分页变化）。旧任务
  没有 `findings.json` 时会从日志推断，并在标题旁标注。表格上方的 Flag
  汇总条直接列出本任务发现的全部 flag，点击可复制或跳到对应结果；隧道类
  载荷结果的详情弹窗内还有载荷预览与“破解”表单，见下文。
- **产出**：任务结束后列出文件，可单文件下载或一键打包 ZIP。分析结果类文件
  （`findings.json`、`findings.csv`、`annotations.json`、`log_*.csv` 等）
  不出现在产出列表，详细发现在"分析结果"与"统计图表"查看；文件仍在磁盘上，
  可通过 `/api/download?job=<id>&path=<file>` 精确下载。
- **批量队列**：左侧文件选择框或拖拽区一次选择多个抓包或日志时，会调用
  `/api/batch` 排队执行；面板可设置并发数（1–4），暂停/继续队列、拖拽调整
  排队顺序，逐行显示状态、进度、当前功能，并可查看日志、下载报告或取消任务；
  “合并报告”把已完成任务汇总为一个 Markdown/HTML 文档。刷新页面不会丢任务，
  因为队列状态保存在服务端 `JobManager` 中。
- **统计图表**：对当前抓包任务调用时间线、协议分层、IP 会话与拓扑统计，绘制
  SVG 流量时间线、协议分层、Top 会话柱状图和会话拓扑；可切换“按字节/按帧数”
  和 30/60/120 个时间桶。时间线支持滚轮缩放、拖拽框选与双击重置，点击时间桶
  或协议条可下钻到对应数据包；键盘可左右选桶、Enter/空格下钻（活动桶高亮并显示
  时间/帧数/字节与读屏提示）；时间桶与协议详情下钻弹窗可复制弹窗文本，或下载
  CSV（列 `frame,time,protocol,src,dst,info`，RFC 4180 转义 + CRLF）与 JSON（与
  `/api/action` 响应一致，格式化缩进）；图表可导出 SVG/PNG/CSV（时间线 CSV 含
  `index,time,elapsed_seconds,frames,bytes,kind`，抓包/日志任务通用）。对文本日志任务同样可用：
  时间线基于日志时间戳聚合事件数，协议分层显示日志级别（error/warn/info/debug）
  计数，“Top 会话”切换为按 client_id/user/IP 统计的 **Top 实体**，拓扑在日志
  能同时得到客户端 IP 与对端标识（server/host/program）时绘制；日志没有字节
  数，相关图表按条数加权。日志任务还会额外显示 **实体统计** 卡片：维度下拉框
  （client_id/user/IP/网段等，来自该日志实际可用的维度，默认 client_id）切换
  后重新统计，上方为 Top 10 横向条形图，下方表格列出每个值的
  次数/占比/失败次数/失败率/成功次数/成功率/首次/末次，超过 50 条时提示
  完整数据见 `log_entities.csv`。接口为
  `POST /api/action {action:"stats", sub:"entities", pcap, dimension, limit,
  success_regex, fail_regex, subnet_prefix}`；成功/失败正则与前缀非法时自动
  回退默认口径（/24 默认、范围 8–32、IPv6 固定 /64），与日志功能的任务参数
  （`log_success_regex` / `log_fail_regex` / `log_subnet_prefix`）一致。
- **TLS 密钥**：“设置 → 上传 TLS keylog / 私钥…”会把文件存入
  `<cache>/keys` 并写入 `tls_keylog` / `tls_private_key`；加密私钥可在
  `config.ini` 配置 `tls_key_passphrase`（或用 `FNET_TLS_KEY_PASS` 环境变量）
  自动解密。解密时会用证书链匹配私钥并按服务端端点选择，失败时列出本机可用
  密钥与排查建议；QUIC/HTTP3 连接也会一并识别。
- **报告**：自动生成纯文本、Markdown 与 HTML 版本；HTML 自带样式并支持
  打印为 PDF，“文件”菜单可选择导出章节，历史任务也可直接下载；历史报告弹窗
  提供“复制报告 / 下载 HTML / 下载 Markdown”。
- **快捷键**：`Ctrl/Cmd + Enter` 开始分析；文件路径输入框回车加载。

## 安全模型

- 默认只绑定 `127.0.0.1`，不监听公网。
- 每次启动生成随机 token，注入 `index.html` 的 `window.FNET_TOKEN`；
  除 `/api/health` 外所有 API 都要求 `X-Fnet-Token` 或 `?token=`。
- 静态文件路径用 `Path.is_relative_to()` 校验，阻止目录穿越与同前缀兄弟目录。
- 上传大小由 `max_upload_mb` 控制（默认 1024），只接受
  `.pcap/.pcapng/.cap/.dmp/.etl` 抓包与 `.log/.txt/.out/.jsonl/.ndjson/.json/
  .csv/.tsv` 文本日志；TLS 密钥上传（`X-Kind`）额外限制为 8 MiB，并校验
  keylog 标签或 PEM 私钥头。
- 响应带 `X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`；
  首页 CSP 为 `script-src 'self' 'nonce-<每响应随机>'`——只有内联注入 token 的
  那一段脚本带 nonce，`'unsafe-inline'` 已移除；`style-src` 仍保留
  `'unsafe-inline'`，因为进度条等位置使用内联 `style=`。
- Host 校验：回环绑定默认只允许 `localhost`、`127.0.0.1`、`[::1]`（可带端口），
  缺失 Host（HTTP/1.0 或非浏览器客户端）放行；非回环绑定默认任意 Host，配置
  `allowed_hosts` 后按逗号分隔的白名单匹配（`*` 表示任意；回环绑定下作为追加项）。
  写请求若带 Origin 则必须与 Host 主机名一致，`Origin: null` 与
  `Sec-Fetch-Site: cross-site` 被拒绝，无 Origin 的 curl/CLI 保持可用。
- token 比较前统一编码为字节，非 ASCII 输入只会得到 401，不会触发预认证异常；
  500 响应只返回通用文案，异常详情写日志。WebUI/MCP/PCAP-over-IP 与核心
  logger/tshark echo 输出均走管道安全 helper，stdout/stderr 管道关闭时不 panic。
- 服务没有 shell 执行接口：菜单动作是固定枚举，外部工具一律以 argv 数组启动；
  但 `plugin_add`/`plugin_run` 允许用户登记自己的工具命令（见 `docs/PLUGINS.md`）。

## API 一览

所有响应都是 JSON（下载接口除外）。错误格式：

```json
{"ok": false, "error": "说明"}
```

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/` | 单页应用（注入 token/version） |
| GET | `/static/*` | CSS/JS/图标 |
| GET | `/api/health` | `{"ok":true,"version":"..."}`，无需 token |
| GET | `/api/meta` | 功能、分类、主题、工具、配置、路径、`presets`（场景预设）、`samples`（内置示例）、`initial` |
| GET | `/api/maintenance` | 存储占用与任务统计：`tshark_cache`/`jobs`/`uploads`/`total_bytes`，`jobs` 含 `count`/`deletable`/`active`/`bytes`/`path`，`uploads` 含 `bytes`/`files`/`path`/`deletable`/`deletable_bytes` 以及宽限期字段 `recent`/`recent_bytes`/`grace_secs`；同时返回同内容的 `usage` 字段 |
| POST | `/api/maintenance/clean` | 清理存储：`targets` 为非空字符串数组，支持 `tshark_cache`、`completed_jobs`、`uploads`（仅删未引用且已过宽限期的上传，保留任务引用/`.part`/符号链接/宽限期内文件）；queued/running 时清理 tshark 缓存返回 409，未知 target 返回 400；返回 `cleaned.targets`/`bytes_freed`/`jobs_deleted`/`files_deleted`/`files_skipped_recent` 与更新后的 `usage` |
| GET | `/api/config` | 当前配置快照 |
| POST | `/api/config` | 保存某个 section 的键值；热更新到后续任务与 tshark 设置（无需重启） |
| GET | `/api/jobs` | 任务列表 |
| GET | `/api/jobs/<id>?cursor=N` | 任务状态、增量日志、产出列表 |
| POST | `/api/jobs/<id>/cancel` | 取消任务 |
| GET | `/api/history` | 历史任务列表（含已结束的磁盘任务） |
| GET | `/api/history/<id>` | 历史任务元数据、报告文本与产出 |
| POST | `/api/history/<id>/delete` | 删除历史任务及其输出目录 |
| GET | `/api/findings?job=<id>` | 结构化结果（`q`/`kind`/`level` 过滤，`format=csv` 下载） |
| GET | `/api/packet?job=<id>&frame=N&context=2` | 数据包摘要、相邻帧与 `-V` 解码详情；`format=pcap` 下载片段 |
| GET | `/api/stream?job=<id>&frame=N&format=ascii|raw` | 跟随该帧所属 TCP/UDP 流；`format=ascii` 返回 UTF-8 文本，`format=raw` 返回十六进制；上限 4 MiB，返回 `protocol/stream/truncated/bytes/limit` |
| POST | `/api/analyze` | 创建分析任务 |
| POST | `/api/jobs/<id>/pause` | 请求在当前功能结束后暂停 |
| POST | `/api/jobs/<id>/resume` | 继续已暂停/中断的任务 |
| GET | `/api/compare?base=<id>&target=<id>&format=json\|csv\|html\|markdown` | 对比两个任务的 findings（新增/消失/共有）；默认 JSON，`format=csv` 返回 RFC 4180 CSV 附件，`format=html` 返回自包含 HTML 报告（严格 CSP），`format=markdown` 返回 Markdown 摘要（`text/markdown`），非法 format 返回 400 |
| GET | `/api/topology?job=<id>` | 端点拓扑图数据（`nodes`/`links`，复用会话统计） |
| GET | `/api/annotations?job=<id>` | 该任务 findings 的人工标注（按 `seq` 索引） |
| POST | `/api/annotations` | 设置/清除一条结果的标注（`job`、`seq`、`status`、`note`），持久化到 `<job>/annotations.json` |
| POST | `/api/annotations/batch` | 批量设置/清除多条结果的标注（`job`、`seqs` 上限 1000、`status`、`note`）；写入前校验全部 seq，返回更新后的 `annotations` |
| GET | `/api/crack?id=<task>` | 查询一次 hashcat 破解的实时状态、日志与已破解密码 |
| POST | `/api/crack` | 对一条哈希结果启动 hashcat（`job`、`seq`，可选 `wordlist`/`workload`/`optimized`/`force`/`timeout`/`extra`），设置写回配置 |
| POST | `/api/crack/cancel` | 停止正在运行的破解任务（`id`） |
| GET | `/api/smb/hints?job=<id>&stream=<n>` | SMB3 解密对话框的自动填入线索：可容纳多条 SMB 流与多个账号；`hints`/`sources` 给出明文密码、NT 哈希、会话密钥、账号、域、TCP 流及每条自动填入值的来源，`accounts` 列出可选账号，`notes` 是给人看的说明 |
| POST | `/api/smb/decrypt` | 用密码 / NT 哈希 / 会话密钥解密 SMB3 流量（`job`，可选 `password`/`nt_hash`/`session_key`/`user`/`domain`/`stream`），会话密钥落盘到 `<job>/smb3_keys.txt` |
| POST | `/api/replay` | 生成会话重放脚本（`job` + `stream` 或 `frame`；HTTP 返回 requests 版，裸 TCP 返回 socket 版） |
| GET | `/api/rules` | 当前自定义规则文件、规则数量与名称 |
| POST | `/api/rules` | 设置自定义规则文件路径（空字符串关闭） |
| GET | `/api/capture/interfaces` | 列出 tshark 可见网卡 |
| GET | `/api/capture/status` | 实时抓包状态、文件、大小与耗时 |
| POST | `/api/capture/start` | 开始抓包（`interface`、`filter`、`name`） |
| POST | `/api/capture/stop` | 停止抓包，可选 `analyze` 直接提交分析 |
| POST | `/api/batch` | 批量创建任务（`pcaps`，也接受日志路径、`features`、`params`、`concurrency`） |
| POST | `/api/upload` | 上传抓包或文本日志（multipart 流式写入临时文件，或原始 body）；`X-Kind: keylog/key` 上传 TLS 密钥，`X-Kind: rules` 导入规则文件 |
| GET | `/api/log?job=<id>&since=N` | 仅取增量日志 |
| GET | `/api/report?job=<id>&format=<html\|markdown>&sections=...` | 渲染可下载/内联查看的报告 |
| GET | `/api/download?job=<id>&path=<file>` | 下载单个产出 |
| GET | `/api/download?job=<id>` | 打包下载全部产出（无 `path` 时） |
| POST | `/api/decode` | 文本解码（Base64/Hex/URL/XOR/解压/解码链）；输入上限 2 MiB UTF-8 字节，超限 400；JSON 请求体上限 4 MiB（超限 413） |
| POST | `/api/payload/crack` | 结果详情「破解」按钮：对任务产物（如 `icmp_tunnel_*.bin`）按口令/算法/摘要/盐做定向 openssl 解密；命中返回明文预览、flag 与落盘文件名 |
| POST | `/api/payload/crack` | 对任务产物做定向 openssl 解密（`job`、`path`、口令/候选口令/算法/摘要/盐/`base64`） |
| POST | `/api/action` | 菜单动作（统计、分离、修复、插件等） |
| POST | `/api/shutdown` | 关闭服务 |

### 创建任务

```bash
curl -H "X-Fnet-Token: $TOKEN" -H 'Content-Type: application/json' \
  -d '{"pcap":"/abs/path/x.pcapng",
       "features":["checkBox_10","checkBox_30"],
       "params":{"webshell_password":"pass"}}' \
  http://127.0.0.1:8765/api/analyze
```

`pcap` 字段是通用输入路径：填 `.log`/`.txt`/`.jsonl`/`.csv` 时会创建日志任务，
`features` 可传日志复选框（如 `checkBox_61`），省略时自动使用 5 项日志功能。
`features` 也可以传 handler（`text_scan.keyword_scan`），或使用
`handlers` 字段。返回：

```json
{"ok": true, "job": {"id": "…", "status": "running", "progress": 0, …}}
```

### 轮询任务

```bash
curl -H "X-Fnet-Token: $TOKEN" \
  "http://127.0.0.1:8765/api/jobs/<id>?cursor=0"
```

响应包含 `job`、`logs`、`cursor`、`artifacts`。前端每次把 `cursor` 传回，
只取新增日志，避免长任务重复传输。

### 批量任务

```bash
curl -H "X-Fnet-Token: $TOKEN" -H 'Content-Type: application/json' \
  -d '{"pcaps":["/abs/a.pcapng","/abs/b.pcapng"],
       "features":["checkBox_10","http.extract"],
       "params":{},"concurrency":2}' \
  http://127.0.0.1:8765/api/batch
```

最多一次提交 50 个文件，`concurrency` 会限制为 1–8。返回的 `jobs` 与
`/api/analyze` 相同，初始状态可能是 `queued` 或 `running`。前端通过
`GET /api/jobs` 轮询批量行；任务结束后单包状态、日志与产出仍走
`/api/jobs/<id>`。队列中尚未开始的任务可以直接取消。

队列控制接口：

| 接口 | 作用 |
| --- | --- |
| `GET /api/batch` | 队列快照：状态计数、待执行顺序、暂停标记与并发数 |
| `POST /api/batch/pause` | 暂停队列，正在运行的任务继续完成 |
| `POST /api/batch/resume` | 继续执行排队任务 |
| `POST /api/batch/reorder` | 传 `{"ids":[...]}` 调整排队顺序 |
| `POST /api/batch/concurrency` | 传 `{"concurrency":1-8}` 调整并发 |
| `GET /api/batch/report?jobs=<id,id>&format=md\|html` | 下载合并报告 |

### 上传 TLS 密钥

```bash
# NSS keylog
curl -H "X-Fnet-Token: $TOKEN" -H 'X-Filename: browser.log' \
  -H 'X-Kind: keylog' --data-binary @browser.log \
  http://127.0.0.1:8765/api/upload

# PEM 私钥（仅非前向保密套件）
curl -H "X-Fnet-Token: $TOKEN" -H 'X-Filename: server.pem' \
  -H 'X-Kind: key' --data-binary @server.pem \
  http://127.0.0.1:8765/api/upload
```

密钥保存到 `<cache>/keys`，响应中的 `config` 字段说明写入了哪个配置项
（`tls_keylog` 或 `tls_private_key`）。上传时会校验 keylog 标签或
`PRIVATE KEY` 头，格式不符直接返回 400。

### 任务历史

`GET /api/history` 同时扫描内存中的任务与 `~/.cache/fnet/jobs/*/job.json`，
按创建时间倒序返回。任务在创建与结束时各写一次快照，因此进程重启后仍可
回看已结束任务：

```bash
curl -H "X-Fnet-Token: $TOKEN" http://127.0.0.1:8765/api/history
curl -H "X-Fnet-Token: $TOKEN" http://127.0.0.1:8765/api/history/<id>
curl -X POST -H "X-Fnet-Token: $TOKEN" \
  http://127.0.0.1:8765/api/history/<id>/delete
```

详情接口返回 `job`、`report`（最多 200k 字符）与 `artifacts`。删除接口只
允许删除已结束的任务；正在运行的任务会返回 400。前端“重跑”会复用历史
任务的输入路径、功能与参数，再次调用 `/api/analyze`。

### 报告导出

任务结束时会在输出目录自动写入三份报告：`report.txt`（纯文本）、
`report.md`（Markdown）和 `report.html`（自包含样式，可离线打开，也可用
浏览器打印为 PDF）。WebUI 的“文件”菜单可以查看 HTML 报告，或在导出对话框
里选择格式与章节；“任务历史”的每一行也提供 HTML 下载。

```bash
# 下载 HTML，仅包含概要和关键发现
curl -H "X-Fnet-Token: $TOKEN" \
  "http://127.0.0.1:8765/api/report?job=<id>&format=html&sections=summary,findings"

# 在浏览器中直接打开（Content-Disposition: inline）
curl -H "X-Fnet-Token: $TOKEN" \
  "http://127.0.0.1:8765/api/report?job=<id>&format=html&inline=1"
```

`sections` 取值：`summary`（概要）、`features`（功能清单）、
`findings`（关键发现）、`log`（完整日志）、`artifacts`（产出文件）、
`params`（分析参数）。留空时使用默认章节（不含参数）。旧任务没有
Markdown/HTML 文件时，会从 `report.txt` 重建日志后再渲染。`findings` 与
`timeline` 只保留成功结果（`info`/`good`）；报告文件自身不会出现在
`artifacts` 列表中。

报告中的所有流量内容都会经过 HTML 转义，只有 `flag{...}` 会被包成
`<mark>` 高亮；HTML 响应带 `CSP: default-src 'none'`，不会执行流量包里的
任何脚本。

### 结构化结果

功能处理器在写日志的同时会把可汇总的发现记录成结构化结果，任务结束时写入
输出目录的 `findings.json` 与 `findings.csv`。接口：

```bash
# JSON：默认最多返回 5000 条
curl -H "X-Fnet-Token: $TOKEN" \
  "http://127.0.0.1:8765/api/findings?job=<id>"

# 服务端过滤
curl -H "X-Fnet-Token: $TOKEN" \
  "http://127.0.0.1:8765/api/findings?job=<id>&kind=hash&q=administrator&level=good"

# CSV 下载（不做截断）
curl -H "X-Fnet-Token: $TOKEN" \
  "http://127.0.0.1:8765/api/findings?job=<id>&format=csv" -o findings.csv
```

响应字段：

| 字段 | 说明 |
| --- | --- |
| `findings` | 记录数组，含 `kind`、`level`、`frame`、`feature`、`summary`、`detail`、`time` |
| `total` | 过滤前的总数 |
| `count` | 过滤后的数量 |
| `kinds` | 各分类计数，用于筛选下拉与摘要 |
| `derived` | 旧任务无 `findings.json` 时为 `true`，结果由日志推断 |
| `truncated` | 命中数量超过返回上限时为 `true` |

`kind` 取值：`flag`、`credential`、`hash`、`http`、`webshell`、`sql`、
`dns`、`file`、`protocol`、`log`、`other`；`level` 与日志级别相同。
导出 CSV 的列固定为 `类别,级别,帧,时间,功能,摘要,详情`。

#### 结果标注

“分析结果”页点击任意条目，可以为其设置人工标注：
`status` 取 `confirmed`（已确认）/ `false_positive`（误报）/ `starred`（星标），
并附带一段自由备注。标注持久化到任务目录的 `annotations.json`，
`GET /api/findings` 会把 `annotation` 字段合并回对应条目；
`/api/compare` 的 diff 逻辑保持不变。分析结果筛选栏提供标注状态下拉框
（全部 / 无标注 / 已确认 / 误报 / 星标，选项实时显示数量），与类别、级别、搜索
组合筛选；每行摘要旁显示紧凑标注 badge（已确认/误报/星标/备注），保存或清除
标注后 badge、计数与筛选结果实时更新；选中多条后可用批量操作栏一次标为已确认/误报/星标或清除标注（调用 `POST /api/annotations/batch`，请求期间禁用并带 `aria-busy`，失败保留选择并显示中文错误）；CSV/JSON 导出仍为全量任务口径。结果表默认按时间倒序
（`capture` 抓包侧时间优先，其次记录时间，相同时间按发现顺序倒序），
点击帧号可直接打开数据包详情。

#### 一键 hashcat 破解

类别为“哈希”且带有 hashcat 格式哈希行的结果，详情弹窗底部会出现
“用 hashcat 破解”按钮（NetNTLMv1/v2、Kerberos AS-REP/TGS-REP、NTLM、
WPA 22000 等，模式由功能写入 `extra.mode`，旧任务按摘要推断）。弹窗中可以
调整：

- 字典路径（与 Wi-Fi 破解共用 `passwddir`，运行后持久化到配置）
- 加速档位 `-w`（1–4）、优化内核 `-O`、强制模式 `--force`
- 超时时间与附加参数（如 `-r rules/best64.rule`）

破解在后台线程运行，弹窗实时显示 hashcat 日志、进度与最终状态；命中后直接
显示密码并可一键复制。所有设置都会写回 `config.ini`，下次打开沿用。

#### 一键解码编码串

详情弹窗会自动检测摘要 / 详情 / `extra` 里的疑似编码串（Base64、Hex、URL
编码，判定规则见前端 `app.js` 的 `findEncodedStrings`），命中时在详情区
下方显示“一键解码”面板：每处命中一组按钮，默认自动解码第一处；解码结果
（含多步解码链）以等宽块逐行展示在弹窗内，可复制，`flag{...}` 自动高亮。
面板还提供“在 CyberChef 中打开”（浏览器整页打开，复用工具菜单的
CyberChef 入口）。解码失败的原因只显示在面板内，不影响弹窗其余交互。

#### 文本工具页

主区域“文本工具”页在原有“一键解码”卡片下方提供纯前端“编码 / 哈希 / JWT 工具”
卡片，所有计算都在浏览器本地完成、不调用后端：

- **工具**：Base64、URL、Hex、ROT13、JSON、SHA-1、SHA-256、JWT；Base64/URL/Hex
  支持编码与解码，JSON 支持格式化（2 空格缩进）与压缩，ROT13 为对称替换，
  SHA-1/SHA-256 输出小写十六进制摘要，JWT 解码 Header/Payload/签名摘要并标注
  `exp`/`iat`/`nbf` 的本地时间（带 UTC 偏移与时区名）、UTC 时间与状态；JWT 可选
  签名校验按 `Header.alg` 支持 HS256/HS384/HS512（HMAC 密钥）与 RS256/RS384/RS512
  （SPKI 或 PKCS#1 PEM 公钥），通过 Web Crypto 校验并显示通过 / 不匹配 / `alg=none`
  未签名（不视为通过）/ 缺少密钥 / 算法不支持 / 公钥解析失败 / Web Crypto 不可用等状态；
  解码时若已填写对应密钥/公钥自动校验，也可单独点击“校验签名”；结果只显示在独立
  live region，不影响输出/复制/下载，密钥/公钥不写入本地存储也不进入输出内容
- **操作**：选择工具与操作模式后点击“编码/解码/格式化/压缩/解码 JWT”或按
  `Ctrl/Cmd+Enter` 执行；“交换输入/输出”把结果回填为输入（JWT 结果为分节报告，
  交换按钮禁用并给出原因提示），“清空”重置状态，“复制结果”复制输出并给出
  成功/失败提示；“载入文件”读取不超过 2 MiB 的 UTF-8 文本文件（严格解码、去 BOM、
  非 UTF-8/超限给出中文错误），“下载结果”把当前输出导出为
  `fnet-text-<tool>-<UTC时间戳>.txt`（无结果或计算中禁用）
- **输入处理**：按 UTF-8 处理 Unicode；Base64 解码忽略空白并容忍缺失的 `=`
  填充；Hex 解码忽略空白、逗号、冒号与 `0x` 前缀；URL 解码遇到非法百分号
  报错且 `+` 不转空格；JSON 非法时提示原因与行列位置；JWT 忽略空白，要求标准
  三段 `header.payload.signature`（允许空签名并保留末尾点号，拒绝两段/五段 JWE），
  base64url 严格校验字符/填充/长度，Header/Payload 必须为 UTF-8 JSON 对象；
  SHA 哈希与 JWT 签名校验通过 Web Crypto 异步计算（不可用时提示需
  HTTPS/localhost），计算期间按钮 disabled 并带 `aria-busy`；JWT 密钥为 password
  输入、公钥为 textarea，清空/切换工具会重置校验状态与输入
- **可访问性与国际化**：工具/操作按钮使用 `aria-pressed`，输入输出带
  `aria-describedby` 提示与 `role="status"` live region；中英文案成对覆盖按钮、
  提示与错误信息，390px 视口不溢出

#### Flag 汇总条与载荷破解

“分析结果”表格上方的 Flag 汇总条收集 `kind=flag` 的条目，并扫描其它结果
`extra.flags` 里的 flag 作为兜底；去重保序，显示“发现 N 个 Flag”。每个 chip
带一个“复制”按钮；来自 `kind=flag` 的 chip 点击后打开对应结果详情，只有
`extra.flags` 兜底出来的 chip 点击即复制。详情弹窗里 `kind=flag` 或带
`extra.flags` 的结果顶部也会显示同样的 Flag 横幅。

Flag 展示统一规范化：只把 `flag` 前缀的大小写改成小写（抓包原文可能是
`FLAG{...}`），`CTF{}`、`NSSCTF{}` 等其它前缀保持原样；原文匹配保存在
`extra.raw_flag`，详情里也会注明“原文匹配 …”，平台区分大小写时按原文提交。

隐蔽信道结果统一以 `kind=protocol` 记录，`extra.kind` 区分 `length`（载荷/取值
长度）与 `timing`（包间隔），`extra.protocol` 为 `ICMP`/`DNS`/`TCP`/`UDP`，
`extra.variant` 是实际命中的读法（可打印取值、原始字节、Base64 索引、毫秒/
厘秒/分秒数值或短长二值化），`extra.output` 指向落盘的解码文本；解出 flag 时
另有独立的 `kind=flag` 条目进入 Flag 汇总条。

隧道类结果（`extra.artifact`/`extra.bin` 以 `.bin` 结尾，或 `extra.encrypted`
为真）的详情弹窗内联“载荷”面板：

- 头部显示载荷文件名，可下载原文件
- “载荷预览”展示重组后的原始文本（最多约 180px 高的等宽滚动块），可复制；
  没有文本预览时提示载荷为二进制
- “破解”展开内联表单：题目口令、候选口令（每行一个）、算法、摘要、盐
  （自动 / `Salted__` / `-nosalt`）以及“载荷是 Base64 文本”开关；留空算法、
  摘要、盐即自动跑常见配方
- “开始破解”调用 `POST /api/payload/crack`，请求体为
  `{job, path, password?, passwords?, cipher?, digest?, salted?, base64?}`；
  命中时面板内显示算法/摘要、口令、配方、高亮的 flag、明文预览与“已保存”
  文件名，并可直接下载解密文件；未命中时显示尝试次数、命令配方与失败原因，
  不会弹全局 toast。载荷面板排在“一键解码”面板之前。

#### SMB3 解密对话框

“分析结果”里 `extra.protocol == "smb2"` 的结果，详情弹窗底部有
“解密 SMB3”按钮，打开凭据对话框。“SMB3 加密流量”这类结果只带 TCP 流号，
所以前端会先请求 `GET /api/smb/hints?job=<id>&stream=<n>`，把服务端拼出来的
线索直接填进表单；来源按下面的优先级合并，空串不算有值：

- 被点击结果自带的 `extra`（`hash` / `user` / `domain` / `stream`）优先于服务端线索
- SMB NTLM 认证结果提供账号与域
- NTLM 验证、`smb_password.candidates` 与 hashcat（`-m 5600`）命中提供明文密码
- 上次 SMB3 解密写下的 `<job>/smb3_keys.txt` 提供会话密钥
- SMB3 加密流量结果提供 TCP 流号

只有 32 位十六进制的裸 NT 哈希才会填进“NT 哈希”框；NetNTLMv2 哈希行必须先
破解（详情弹窗的“用 hashcat 破解”或“用 NTLM 离线破解”），否则该字段留空。
对话框正文第二段列出自动填入的字段与来源，例如
`已自动填入：明文密码（NTLM 破解命中）、账号（SMB NTLM 认证）`；一条线索都没有
时改为提示先运行 NTLM 验证 / SMB 密码候选。

弹窗底部的“重新检测”按钮在不关闭对话框的情况下重新拉取线索：只覆盖用户没有
输入过的输入框，并重写来源说明与一条 toast 摘要。`/api/smb/hints` 不存在
（旧版本服务）、返回 `ok: false` 或请求异常时，对话框照旧打开，不报错。
存在多个账号时，表单顶部给出“选择账号”下拉框（`域\账号 · 流 N`），切换即填入
该账号的账号 / 域 / TCP 流与已破解密码，并清掉上一个账号遗留的密码与哈希。

日常发现（SMB 协商方言、候选密码数量等信息级行）只出现在分析日志与 `smb_password_candidates.txt` 中，不再出现在“分析结果”里；可操作的结果由 `SMB加密链路智能串联` 与 `NTLM HASH提取` 承担，恢复的旧任务仍可能包含那些旧行。

解密成功后结果视图按 `流 3 · AES-GCM · <hex>` 列出会话密钥，`smb3_keys.txt`
等产出文件通过 `/api/jobs/<id>` 刷新到“产出文件”页。

### 菜单动作

`POST /api/action` 的 `action` 取值：

| action | 额外字段 | 作用 |
| --- | --- | --- |
| `stats` | `sub=ports/http_uri/ip/hierarchy/timeline/topology/protocol/timeline_packets` | 端口、URI、IP 会话、协议分层、时间线、会话拓扑、协议下钻与时间桶数据包；输入为文本日志时（`kind="log"`）自动改为日志时间线、日志级别分层、Top 实体与客户端→对端拓扑 |
| `export_objects` | — | 一键导出所有对象 |
| `carve` | — | 一键分离所有文件（foremost/binwalk） |
| `repair` | — | 用 pcapfix 修复 |
| `etl` | — | ETL 转 pcapng |
| `http_login` | — | 识别 HTTP 登录成功的账号密码（创建任务） |
| `plugin_run` | `key`, `target` | 运行 CyberChef 等工具 |
| `plugin_add` / `plugin_remove` | `name`, `command` | 管理自定义工具 |
| `open_path` / `open_log` | `path` | 在系统文件管理器中打开目录 |
| `open_url` | `url` | 在浏览器打开 http(s) 链接 |
| `save_config` / `reload_config` | — | 保存/重新加载配置 |
| `update_check` | — | 返回开源更新说明（不联网） |

需要外部工具的动作在工具缺失时返回明确的错误信息。

“专项功能”菜单中的“协议凭据提取”“SMB2 文件访问与 NTLM 认证”“协议自动识别”
“跨协议凭据关联”“认证时间线”和“深度 flag 扫描”不是复选框功能，前端会分别以
`protocols.credentials`、`protocols.smb2`、`protocols.detect`、
`forensics.correlate`、`forensics.timeline`、`text_scan.deep` 作为 handler 调用
`/api/analyze`，因此同样有日志、进度、报告与结构化结果。HTTP/2 与 LDAP 深度解析
也通过 `protocols.http2`、`protocols.ldap` 直接调用。

## 反代与远程访问

Fnet 没有内置 TLS，也不做多用户隔离。若确实需要远程访问，请放在
SSH 隧道或带认证的反向代理之后：

```bash
ssh -L 8765:127.0.0.1:8765 user@server
```

不要把 `--host 0.0.0.0` 直接暴露到公网。若反向代理在回环地址上使用自定义域名，
请在 `config.ini` 配置 `allowed_hosts = fnet.lan,10.0.0.5:8765`；代理应保留原始
Host（如 nginx `proxy_set_header Host $host`），否则跨站写请求的 Origin 校验会
拒绝不匹配的请求。
