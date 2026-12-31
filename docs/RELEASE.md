# 发布说明

Fnet 使用 Rust 实现，发布产物是 `fnet-rs` 二进制、配套资源（`rust/assets`、
`rust/webui/static`）以及可选的容器镜像 `ghcr.io/fyfhcgch/fnet`。仓库不再提供
Python 包或 PyPI 发布。

## 版本号

版本号保持同步：

- `rust/Cargo.toml` 的 `[workspace.package].version`（各 crate 继承）
- `_config.yml` 的 `version:`（教程站点版本徽章）

发布前可用 `rg -n '^version' rust/Cargo.toml _config.yml` 核对。

## 本地构建与校验

```bash
cd rust
cargo test --workspace --locked
cargo build --release --workspace --locked
cd ..
node --check rust/webui/static/app.js
FNET_HOME=/tmp/fnet-release ./rust/target/release/fnet-rs --version
FNET_HOME=/tmp/fnet-release ./rust/target/release/fnet-rs --list-features
FNET_HOME=/tmp/fnet-release ./rust/target/release/fnet-rs --doctor
FNET_HOME=/tmp/fnet-release ./rust/target/release/fnet-rs \
  -C tests/data/http_ntlm.pcap --features checkBox_10,checkBox_30 --json
```

## 打包

- **二进制包**：`rust/target/release/fnet-rs` + `rust/assets/` +
  `rust/webui/static/`。运行时从仓库/安装根目录启动（或设置
  `FNET_ASSETS=/path/to/assets`）；`rust/assets` 与 `rust/webui/static` 保持同级。
- **容器镜像**：`docker build -t fnet:latest .`，或使用
  `docker compose up -d`。镜像内 `/app/fnet-rs` + `/app/assets` +
  `/app/webui/static`，WebUI 监听容器内 `0.0.0.0:8765`，请只映射到本机回环。

## GitHub Actions 发布

`.github/workflows/ci.yml` 在推送/PR 时运行：

1. `Rust workspace`：安装 `tshark`，执行 `cargo test --workspace --locked`、
   `cargo build --release --workspace --locked` 与 CLI 冒烟。
2. `Docker image`：`docker build` 并启动容器检查 `/api/health`。
3. `Publish image to GHCR`：在推送 `v*` 标签或手动触发时构建多架构
   （amd64/arm64）镜像并推送到 GHCR，使用仓库自带 `GITHUB_TOKEN`。

打标签发布镜像：

```bash
git tag v2.21.3
git push origin v2.21.3
```

## 发布前检查清单

- [ ] `cd rust && cargo test --workspace --locked` 全量通过
- [ ] `cd rust && cargo build --release --workspace --locked` 成功
- [ ] `node --check rust/webui/static/app.js` 通过
- [ ] 版本号在 `rust/Cargo.toml` 与 `_config.yml` 一致
- [ ] 功能计数与文档一致（57 功能 / 14 分类；`docs/FEATURES.md`、README、
      `manual/features.md` 分类标题与首页 `index.md` 徽章）
- [ ] 干净环境或容器内 `fnet-rs --version`、CLI 冒烟与 WebUI `/api/health` 正常
