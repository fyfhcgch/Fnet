# Fnet Rust port

Cargo workspace for the Rust implementation of Fnet (`fnet-rs`). The Python
package stays untouched as the parity oracle; both CLIs and the WebUI share the
same wiring per crate.

## Crates

- `fnet-core` — paths/config/registry/findings/report/tshark/pcap/logfile/
  context/handler/job/rules/codec/webapi. 82 unit tests.
- `fnet-features` — all 57 checkbox features plus the 9 `protocols.*` handlers
  and 7 extra handlers (73 registered handlers total). 254 unit tests + 7
  Python-oracle parity snapshot tests.
- `fnet-web` — axum WebUI HTTP API, MCP stdio server, PCAP-over-IP, live
  capture, crack/ntlmcrack and analysis helpers. 19 tests.
- `fnet-cli` — binary `fnet-rs`, parity port of `fnet/cli.py`: headless
  analysis (`-C`), `--json`, `--features`/`--all`/`--param`, `--rules`,
  `--shards`, `--resume`, `--compare`, `--list-features`, `--list-tools`,
  `--doctor`, `--clean-cache`, `--version`, `--mcp`, `--pcap-over-ip`, and
  WebUI serving. 3 tests.
- `fnet-bench` — micro-benchmark harness for the native pcap reader/decoder.

`scripts/gen_rust_registry.py` regenerates `fnet-core/src/registry.rs` from
`fnet/features/registry.py` (57 features / 14 categories / 2 pcap defaults /
5 log defaults).

## Build and test

```sh
cd rust
cargo build --release
cargo test --workspace
./target/release/fnet-rs --list-features
FNET_HOME=/tmp/fnet-rs-dev ./target/release/fnet-rs -C ../tests/data/dns_arp_icmp.pcap --features checkBox_10 --json
FNET_HOME=/tmp/fnet-rs-dev ./target/release/fnet-rs -C ../tests/data/http_ntlm.pcap --features checkBox_30 --json
```

From the repository root, `python3 scripts/rust_parity.py --compare-report`
compares Python and Rust across the default matrix (currently 21/21 PASS) and
`python3 scripts/bench_rust.py --sizes 10,100 --log-size-mb 64 --out
docs/RUST_PERFORMANCE.md` regenerates the performance report. See
`docs/RUST.md` for coverage, known differences and CI notes.
