# Fnet Rust port (W0 scaffold)

Cargo workspace for the Rust port of Fnet. The Python package stays untouched;
`rust/crates/fnet-core` mirrors the Python module layout and both the WebUI and
the CLI are built from the same wiring.

## Crates

- `fnet-core` — paths/config/registry/findings/report/tshark/pcap/logfile/
  context/handler/job, flag codec policy. 62 unit tests.
- `fnet-features` — ported handlers: `text_scan.keyword_scan` (`checkBox_10`,
  tshark row scan with native pcap fallback + log scan) and `http.extract`
  (`checkBox_30`). 8 unit tests + 3 Python-oracle parity tests.
- `fnet-web` — minimal axum WebUI skeleton serving `fnet/webui/static` with
  `__TOKEN__` injection and `/api/health`, `/api/meta`, `/api/jobs`,
  `/api/analyze`, `/api/log`, `/api/findings`, `/api/report`, `/api/download`.
  4 tests.
- `fnet-cli` — binary `fnet-rs`, parity port of `fnet/cli.py`: headless
  analysis (`-C`), `--json`, `--features`/`--all`/`--param`, `--resume`,
  `--compare`, `--list-features`, `--list-tools`, `--doctor`, `--clean-cache`,
  `--version`, and WebUI serving. 3 tests.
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

Oracle parity verified against `python3 -m fnet` on `tests/data/dns_arp_icmp.pcap`
(`checkBox_10`: 11 findings, 9 hits, 2 flags), `tests/data/http_ntlm.pcap`
(`checkBox_30`: 2 findings) and the default two-feature run (26 findings).

## Known gaps (W0)

- Only `text_scan.keyword_scan` and `http.extract` are ported; the other 55
  registry handlers log `功能 <name> 尚未迁移到 Rust 版本` and the job continues.
- Sharding (`--shards`) is modeled (`job.shards`, log line) but does not split
  frame ranges yet; findings/frame numbers still match the single-shard run.
- Rule files (`--rules`), MCP (`--mcp`), PCAP-over-IP (`--pcap-over-ip`),
  annotations, intel enrichment and live capture are not implemented yet.
- The WebUI is a minimal skeleton (no plugins/live/annotations routes yet);
  `--no-browser`/open-browser behavior is not implemented.
