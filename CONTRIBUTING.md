# 贡献指南

感谢你愿意改进 Fnet。小改动（文档、拼写、单个功能修复）可以直接提 PR；涉及
架构、功能清单或界面的改动，建议先开一个 Issue 说明动机和方案，避免返工。

## 开发环境

- Rust stable 工具链（edition 2021）与 `tshark`（`sudo apt install tshark`）
- 不需要 Python；仓库只包含 Rust 实现、WebUI 静态前端与抓包夹具

```bash
cd rust
cargo build --release --workspace          # 产物：rust/target/release/fnet-rs
cargo test --workspace                     # 全量测试
cd ..
FNET_HOME=/tmp/fnet-dev ./rust/target/release/fnet-rs --no-browser
FNET_HOME=/tmp/fnet-dev ./rust/target/release/fnet-rs --list-features
FNET_HOME=/tmp/fnet-dev ./rust/target/release/fnet-rs --doctor
node --check rust/webui/static/app.js
```

`tests/data/*` 是纳入版本库的抓包/日志夹具，Rust 测试直接引用，改动需刻意为之。

## 目录速览

| 路径 | 作用 |
| --- | --- |
| `rust/crates/fnet-core/` | 路径/配置/注册表/findings/报告/tshark/pcap/日志/任务/规则/编解码 |
| `rust/crates/fnet-features/` | 57 个复选框功能、9 个 `protocols.*` 与 7 个额外处理器 |
| `rust/crates/fnet-web/` | axum WebUI API、MCP stdio、PCAP-over-IP、实时抓包 |
| `rust/crates/fnet-cli/` | `fnet-rs` 二进制与参数解析 |
| `rust/assets/` | 字典、Shiro 密钥、图标、默认配置 |
| `rust/webui/static/` | WebUI 单页前端（`index.html` / `app.js` / `style.css`） |
| `docs/` | 架构、功能、WebUI、安全、Rust 与发布说明 |
| `manual/` + `index.md` + `_config.yml` | GitHub Pages 教程站点源文件 |
| `tests/data/` | Rust 测试使用的抓包与日志夹具 |

## 新增一个分析功能

1. 在 `rust/crates/fnet-features/src/` 下实现处理函数，签名为
   `fn handler(ctx: &mut FeatureContext)`。
2. 用 `fnet-features/src/common.rs` 的 `tshark_rows` / `table` / `csv_rows` 取数据，
   不要直接拼 `Command::new("tshark")`；子进程调用保持参数数组、无 shell。
3. 用 `ctx.report(...)` 写日志，`ctx.write_output(...)` 存产出，循环里调用
   `ctx.check_cancel()`；值得汇总的结果用 `ctx.add_finding(...)`。
4. 在 `rust/crates/fnet-features/src/lib.rs:handler_registry()` 注册；复选框 ID 是
   历史遗留的稀疏编号，**不要重编号**。
5. 同步更新 `rust/crates/fnet-core/src/registry.rs`、`docs/FEATURES.md`、README、
   `manual/features.md`（以及首页 `index.md` 的分类徽章数字）与测试。
6. 为新增协议补充 `tests/data/` 样例与 `cargo test` 断言。

## 代码约定

- 界面文案、日志、报告使用中文，保持术语一致；HTML 报告必须对来自抓包的所有文本
  做 HTML 转义。
- 不引入新的 Python 代码或脚本；需要工具时优先复用 `tshark` 与可选外部工具探测。
- 报告渲染与 WebUI API 的错误格式保持一致：`{"ok": false, "error": "..."}`。
- 提交前跑通 `cd rust && cargo test --workspace`；单个处理函数失败会被记录并继续，
  测试应断言日志与产出，而不是断言异常。

## 提交与 PR

- 提交信息用一句中文概括改动，必要时在正文补充动机与影响。
- PR 描述里写明：改了什么、为什么、如何验证（命令或截图）。
- 不要提交 `rust/target`、缓存目录、个人配置或与改动无关的文件。

## 安全与合法使用

Fnet 只用于合法的教学、竞赛与授权测试。Fnet 不会执行流量包中的任何代码。
安全问题请按 [docs/SECURITY.md](docs/SECURITY.md) 的方式私下反馈。
