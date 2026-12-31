# Fnet Rust workspace

Cargo workspace for Fnet (`fnet-rs`), the only implementation in this repository.

## Crates

- `fnet-core` — paths/config/registry/findings/report/tshark/pcap/logfile/
  context/handler/job/rules/codec/webapi. 82 unit tests.
- `fnet-features` — all 57 checkbox features plus the 9 `protocols.*` handlers
  and 7 extra handlers (73 registered handlers total). 254 unit tests + 7
  snapshot tests in `tests/oracle_parity.rs` / `tests/w1f_parity.rs`.
- `fnet-web` — axum WebUI HTTP API, MCP stdio server, PCAP-over-IP, live
  capture, crack/ntlmcrack and analysis helpers. 19 tests.
- `fnet-cli` — binary `fnet-rs`: headless analysis (`-C`), `--json`,
  `--features`/`--all`/`--param`, `--rules`, `--shards`, `--resume`,
  `--compare`, `--list-features`, `--list-tools`, `--doctor`, `--clean-cache`,
  `--version`, `--mcp`, `--pcap-over-ip`, and WebUI serving. 3 tests.
- `fnet-bench` — micro-benchmark harness for the native pcap reader/decoder.

`fnet-core/src/registry.rs` is the feature catalogue (57 features / 14
categories / 2 pcap defaults / 5 log defaults).

## Assets and WebUI

- `assets/` — default config, wordlists, Shiro keys, profile and icon.
- `webui/static/` — SPA (`index.html`, `app.js`, `style.css`), served by
  `fnet-web`.

Run the binary from the repository root so `assets/` and `webui/static/` are
found automatically, or set `FNET_ASSETS=/path/to/Fnet/rust/assets`.

## Build and test

```sh
cd rust
cargo build --release
cargo test --workspace
./target/release/fnet-rs --list-features
FNET_HOME=/tmp/fnet-rs-dev ./target/release/fnet-rs -C ../tests/data/dns_arp_icmp.pcap --features checkBox_10 --json
FNET_HOME=/tmp/fnet-rs-dev ./target/release/fnet-rs -C ../tests/data/http_ntlm.pcap --features checkBox_30 --json
```

See `docs/RUST.md` for coverage, known differences and CI notes, and
`docs/RUST_PERFORMANCE.md` for benchmark numbers.
