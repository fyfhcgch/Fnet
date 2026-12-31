# AGENTS.md

Fnet is a Rust CTF/forensics traffic analyser (`rust/` Cargo workspace, binary `fnet-rs`). One core (`fnet-core` + `fnet-features` + `fnet-web` + `fnet-cli`) powers both the local WebUI and the headless CLI; `tshark` does all protocol parsing. User-facing docs, UI strings and log assertions are in Chinese — keep them consistent.

## Commands

- Runtime needs Rust stable (edition 2021) and `tshark` on `PATH`. Text-log analysis does not need `tshark`.
- Run from the repo root: `./rust/target/release/fnet-rs --no-browser` (build first with `cd rust && cargo build --release --workspace`). Running from the repo root lets `fnet-rs` find `rust/assets` and `rust/webui/static`; override assets with `FNET_ASSETS=$PWD/rust/assets`.
- Headless: `./rust/target/release/fnet-rs -C capture.pcapng --features checkBox_10,webshell.decrypt --param key=value`.
- Introspection: `--list-features`, `--list-tools`, `--doctor`.
- Isolate dev runs with `FNET_HOME=/tmp/fnet-dev ...`; otherwise config/logs/cache go to XDG dirs (`~/.cache/fnet/jobs/<id>/`, `~/.local/state/fnet/logs/`).
- Tests: `cd rust && cargo test --workspace`
  - One crate: `cargo test -p fnet-features`
  - One test: `cargo test -p fnet-features --lib webshell -- --nocapture`
- Frontend syntax check: `node --check rust/webui/static/app.js`.
- CI (`.github/workflows/ci.yml`) runs `cargo test --workspace --locked`, `cargo build --release --workspace --locked`, a CLI smoke test on `tests/data/http_ntlm.pcap`, and a Docker image build/smoke job. There is no Python implementation, Python test suite or Python packaging in this repository.

## Architecture

- `rust/Cargo.toml` is the workspace root; crates: `fnet-core`, `fnet-features`, `fnet-web`, `fnet-cli`, `fnet-bench`. Keep the workspace version in sync with `version:` in `_config.yml` (`rust/Cargo.toml` `[workspace.package].version`).
- `fnet-core` holds paths/config/registry/findings/report/tshark/pcap/logfile/context/handler/job/rules/codec/webapi. `fnet-core/src/registry.rs` is the only feature catalogue: **57 features / 14 categories / 2 pcap defaults / 5 log defaults** (generated from the original Python registry during migration; trust the Rust registry when docs disagree).
- Handlers are module-level functions taking `FeatureContext` and are registered in `rust/crates/fnet-features/src/lib.rs` (`handler_registry()`). There are 73 registered handlers: 57 checkbox features + 9 `protocols.*` + 7 extra handlers (`flows.http_login`, `webshell.decrypt`, `text_scan.deep`, `forensics.correlate`, `forensics.timeline`, `tls.quic`, `ics.mms`).
- Use `tshark_rows`/`table`/`csv_rows` from `fnet-features/src/common.rs` instead of spawning tshark directly; keep subprocess calls argument-array/shell-free. Report with `ctx.report`, save artifacts with `ctx.write_output`, and call `ctx.check_cancel()` inside loops. Notable discoveries are recorded with `ctx.add_finding(kind, summary, frame=..., detail=...)`; keep log line and finding in sync.
- `checkBox_10` defaults to the native streaming pcap scanner (`text_scan.rs`) and falls back to tshark for captures it cannot reproduce exactly; `--rules` uses the Rust rules engine (YARA subset + line regex/JSON; lookaround/backref patterns are skipped because of the `regex` crate).
- Assets live in `rust/assets` (`config.ini`, `shiro_keys.txt`, `profile.yaml`, `wordlists/`, `favicon.ico`); the WebUI SPA lives in `rust/webui/static/{index.html,app.js,style.css}` and is served by `fnet-web` (axum) with `__TOKEN__`/`__NONCE__`/`__VERSION__`/`__APP__` substitution. `fnet-web` implements the `/api/*` surface, MCP stdio (`--mcp`), PCAP-over-IP and live capture. All `/api/*` except `/api/health` require `X-Fnet-Token` (or `?token=`); errors are `{"ok": false, "error": "..."}`.
- `tests/data/*` are tracked capture fixtures used by Rust tests. Do not add Python tooling or tests; use `cargo test` for regression coverage.
- Checkbox IDs are sparse fixed identifiers (`checkBox_10` … `checkBox_67`), not sequential. Never renumber or “tidy” them.
- Adding/removing a feature means updating `registry.rs`, `lib.rs`, the feature handlers, tests, and `docs/FEATURES.md` / README / `manual/features.md` (keep category counts in `index.md` and `manual/features.md` in sync: `## 名称（N）` headings and homepage `<span class="badge">N 项</span>` cards).
- GitHub Pages site is built from `master` root: `_config.yml` + `index.md` + `manual/*.md` + `_includes/` + `_layouts/` + `assets/`. `_config.yml` excludes `docs`, `rust`, `tests` etc. from the published site.

## Testing gotchas

- Job/API tests that write outputs should use `tempfile::tempdir()` and `.with_cache_dir(...)` (see `rust/crates/fnet-features/tests/oracle_parity.rs`) so they never touch the real cache.
- A failing handler is logged and the job continues by design. Assert on log text/artifacts, not on raised exceptions.
- `fnet-features` snapshot tests (`tests/oracle_parity.rs`, `tests/w1f_parity.rs`) assert concrete findings counts/frames captured from the pre-migration Python oracle; some counts depend on tshark version (the default http_ntlm test pins exact totals only on tshark 5+, with a looser check on tshark 4.x).
- For manual HTTP checks, fetch `/`, extract the injected token, then send `X-Fnet-Token`; `/api/health` is the only public endpoint.
