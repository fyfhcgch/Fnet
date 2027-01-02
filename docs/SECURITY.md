# 安全说明

Fnet 处理的是**不可信的抓包与文本日志**，并且会调用外部工具。本文说明它的安全边界、
已知限制与部署建议。

## 威胁模型

Fnet 假设：

- 运行它的机器是可信的，使用者是合法的分析人员；
- 输入的 pcap/pcapng 或日志可能包含恶意载荷、畸形协议、超大字段、压缩炸弹
  或伪造的审计记录；
- 外部工具（tshark、foremost、binwalk、aircrack-ng 等）本身可信，但可能
  被畸形输入触发崩溃。

Fnet 不假设：

- 浏览器所在网络可信；
- 抓包或日志里的内容可以安全执行；
- 多用户共享同一实例是安全的。

## 本地优先

- 默认绑定 `127.0.0.1`，不监听外部网卡。
- 启动时生成随机 token，注入首页；所有写操作与敏感读操作要求
  `X-Fnet-Token`。
- Host/Origin 校验：回环绑定默认仅接受 `localhost`/`127.0.0.1`/`[::1]`（可带端口），
  拒绝其他 Host 以阻断 DNS rebinding 读取首页 token；非 GET 写请求的 Origin
  必须与 Host 主机名一致，拒绝 `Origin: null` 与 `Sec-Fetch-Site: cross-site`。
  非回环绑定默认兼容任意 Host，可用 `allowed_hosts` 配置精确白名单；回环绑定
  下 `allowed_hosts` 作为追加项（用于本机反代自定义域名）。
- 服务不主动联网。“检查更新”只提示从项目仓库获取版本。
- 若确需远程访问，请使用 SSH 隧道或带认证的反向代理；不要直接
  `--host 0.0.0.0` 暴露到公网。反向代理应保留原始 Host 头（如 nginx
  `proxy_set_header Host $host`）。

## 输入处理

- 上传只接受 `.pcap/.pcapng/.cap/.dmp/.etl` 抓包，以及
  `.log/.txt/.out/.jsonl/.ndjson/.json/.csv/.tsv` 文本日志；文件名经白名单字符
  清洗，保存到 `~/.cache/fnet/uploads/`，不会按用户提供的路径覆盖任意文件。
- 默认上传上限 1 GiB，可在配置里调整 `max_upload_mb`。
- 静态文件服务对路径做 `resolve()` 与前缀校验，阻止 `../` 目录穿越。
- JSON 请求体上限 4 MiB，超限返回 413 统一 JSON 错误；文本解码输入上限
  2 MiB（UTF-8 字节），超限返回 400；上传走流式 Body，仍只受 `max_upload_mb`
  限制。
- 所有响应（含静态、下载、报告、4xx/413/500）带 `Cross-Origin-Resource-Policy:
  same-origin`、`Cross-Origin-Opener-Policy: same-origin` 与
  `X-Permitted-Cross-Domain-Policies: none`，配合既有 nosniff/Referrer-Policy/
  X-Frame-Options/Permissions-Policy 头。
- 首页 CSP 限制脚本/样式/连接只能来自 `self`（仅放行注入 token 的内联脚本）；
  响应带 `nosniff` 与 `no-referrer`。

## 不执行输入内容

Fnet 不会：

- 反序列化抓包中的 Java/PHP 对象；
- 运行 Webshell 载荷；
- 打开抓包里的可执行文件；
- 执行日志中的命令或脚本内容；
- 把抓包字段或日志行拼接进 shell 命令。

外部工具通过参数数组调用（`std::process::Command`，无 shell）。抓包的
协议解析交给 `tshark`；文本日志由 `fnet-core` 的日志解析器按行读取并解析。
解密算法（AES/RC4/MD4/RSA/GCM）是纯 Rust 实现，只做字节变换。

## 子进程与取消

- 所有子进程都有超时；用户取消时通过 `cancel` 事件终止进程组。
- `tshark` 字段名冷启动直接查询，失败时从 stderr 识别被拒绝字段并剔除重试，非法
  字段名缓存到 `cache/tshark/invalid_fields_<hash>.txt`；现代 tshark 已移除的
  NTLMSSP 字段会在首次查询前剔除并写入 invalid 缓存；仅在无法识别时回退
  `tshark -G fields` 校验，避免未知字段导致整条查询静默失败。
- 外部工具缺失时功能报错并继续，不会让整个任务崩溃。
- “在 Wireshark 中打开”只在用户点击时启动本机 Wireshark（参数数组，不经
  shell）；未安装或路径不可用时返回提示，不会回退到其它程序。
- `/api/packet` 与 `/api/stream` 只接受任务 ID 与数字帧号，不接收任意路径；
  跟随流通过 tshark `-z follow` 只读执行，输出上限 4 MiB，超时终止子进程。
- WebUI/MCP/PCAP-over-IP 与 fnet-core logger/tshark echo 均使用管道安全输出
  helper：stdout/stderr 管道关闭（BrokenPipe）时安静忽略/退出，不 panic；
  `fnet-cli` 对 BrokenPipe 安静退出 0，其它 I/O 写失败向 stderr 写诊断并退出 1。

## 资源限制

- 日志按任务缓冲，前端用增量 cursor 拉取，避免重复传输。
- 文本/表格输出有行数上限（通常 300 行或 800 行），防止超大抓包或日志耗尽内存。
- 上传、JSON、解码都有上限；跟随流输出上限 4 MiB 且带 120s 超时；任务输出
  写入独立目录，便于清理。WebUI“设置 → 存储与清理…”（`GET /api/maintenance`、
  `POST /api/maintenance/clean`）可查看占用并清理 tshark 缓存、已完成/失败/取消
  任务或未引用上传文件：任务清理保留 queued/running/paused；`uploads` 清理只删除
  `<cache>/uploads` 下未被任何任务引用且已过宽限期的已落盘普通文件，保留任务引用、
  `.part`、符号链接、默认最近 600 秒内修改的文件（`maintenance_upload_grace_secs`
  可调，0 关闭；mtime 不可读或位于未来时保守保留）及 keys/rules/tshark/任务目录；
  tshark 缓存在 queued/running 任务期间拒绝清理（409），未知 target 返回 400，接口
  沿用 token 与同源 Origin 校验。维护弹窗的“复制路径”仅在浏览器本地写入剪贴板
  （clipboard API + execCommand fallback），不落盘、不经过网络。

## 已知限制

- WebUI 无内置 TLS、无多用户/权限模型；token 只防跨站请求，不防本机其它
  进程读取页面。
- 浏览器 `localStorage` 保存主题、部分设置、“最近使用”的功能编号与命令面板最近
  使用命令 ID（`fnet.commands.recent`），不会保存 token。
- 任务历史 `~/.cache/fnet/jobs/<id>/job.json` 会保存该次分析的参数（可能
  包含用户输入的密码、密钥或路径），以便“一键重跑”。共享机器上请使用
  `FNET_HOME` 隔离，或分析结束后删除对应历史任务。
- 结构化结果 `findings.json` / `findings.csv` 会把抓到的账号、哈希、flag、
  解密明文等集中保存在同一任务目录，敏感程度往往高于日志。导出或分享前
  请确认内容，必要时使用 `FNET_HOME` 隔离并在分析结束后删除任务目录。
- 某些功能（Wi-Fi 破解、RDP 重放、CS 解密）依赖外部工具或第三方库，其
  安全性由对应项目负责。
- pcap 解析的健壮性最终取决于 `tshark` 版本；建议保持 Wireshark 更新。

## 合法使用

Fnet 仅用于合法的教学、CTF 竞赛、取证与**获得授权**的安全测试。请勿用于
未经授权的网络监听、凭据窃取或入侵。使用者对自己的行为负责。

## 报告问题

发现安全问题请通过项目仓库的 Issue 私下联系维护者（不要在公开 Issue 中粘贴
真实抓包、日志或凭据）。仓库地址：<https://github.com/fyfhcgch/Fnet>。
