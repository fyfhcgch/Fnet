//! Micro-benchmark harness for the native Rust pcap reader/decoder, keyword
//! scan pipeline and log parser.
//!
//! Usage: ``fnet-bench <capture|log> [--iterations N] [--json] [--mode read|scan|log]``
//!
//! ``read`` (default) benchmarks the pcap reader and packet decoder,
//! ``scan`` benchmarks the native keyword scan pipeline over every frame and
//! ``log`` benchmarks log parsing (first pass + cached reuse).

use std::path::PathBuf;
use std::time::{Duration, Instant};

use fnet_core::config::{Config, DEFAULT_REGMATCH};
use fnet_core::context::{CancelToken, FeatureContext};
use fnet_core::logger::NullLog;
use fnet_core::output::{stderr_line, stdout_line};
use fnet_core::logfile;
use fnet_features::logs;
use fnet_core::pcap::{count_frames_fast, decode_packet, read_packets, PcapReader};
use fnet_core::flag::find_flags;
use fnet_features::text_scan::{compile_pattern, decoded_views, scan_frame_strict, CompiledSet, ScanEvent};
use serde_json::json;

fn median(values: &mut [f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    values.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mid = values.len() / 2;
    if values.len() % 2 == 1 {
        values[mid]
    } else {
        (values[mid - 1] + values[mid]) / 2.0
    }
}

fn compile_default_set(extra_keywords: &str, auto: bool) -> CompiledSet {
    let mut patterns = Vec::new();
    if auto {
        for pattern in DEFAULT_REGMATCH.split(';').filter(|part| !part.is_empty()) {
            patterns.push(compile_pattern(pattern));
        }
    }
    for pattern in extra_keywords
        .split(|ch| ch == ';' || ch == '\n')
        .map(str::trim)
        .filter(|part| !part.is_empty())
    {
        patterns.push(compile_pattern(pattern));
    }
    CompiledSet::new(patterns)
}

fn bench_read(path: &PathBuf, capture: &str, iterations: usize, json_mode: bool) {
    let mut read_ms: Vec<f64> = Vec::with_capacity(iterations);
    let mut decode_ms: Vec<f64> = Vec::with_capacity(iterations);
    let mut packet_count = 0usize;
    let mut total_bytes = 0u64;
    let mut dns_messages = 0usize;
    let mut http_messages = 0usize;
    let mut decoded_packets = 0usize;

    for _ in 0..iterations {
        let start = Instant::now();
        let packets = match read_packets(path) {
            Ok(packets) => packets,
            Err(err) => {
                stderr_line(&format!("读取失败: {err}"));
                std::process::exit(1);
            }
        };
        read_ms.push(start.elapsed().as_secs_f64() * 1000.0);
        packet_count = packets.len();
        total_bytes = packets.iter().map(|p| p.data.len() as u64).sum();

        let start = Instant::now();
        let mut dns = 0usize;
        let mut http = 0usize;
        for packet in &packets {
            let decoded = decode_packet(packet);
            if !decoded.protocol.is_empty() {
                decoded_packets += 1;
            }
            if decoded.dns.is_some() {
                dns += 1;
            }
            http += decoded.http_messages.len();
        }
        decode_ms.push(start.elapsed().as_secs_f64() * 1000.0);
        dns_messages = dns;
        http_messages = http;
    }

    let mean = |values: &[f64]| -> f64 {
        if values.is_empty() {
            0.0
        } else {
            values.iter().sum::<f64>() / values.len() as f64
        }
    };
    let mut read_sorted = read_ms.clone();
    let mut decode_sorted = decode_ms.clone();
    let payload = json!({
        "mode": "read",
        "capture": capture,
        "iterations": iterations,
        "packets": packet_count,
        "bytes": total_bytes,
        "read_ms": {
            "min": read_ms.iter().cloned().fold(f64::INFINITY, f64::min),
            "median": median(&mut read_sorted),
            "mean": mean(&read_ms),
        },
        "decode_ms": {
            "min": decode_ms.iter().cloned().fold(f64::INFINITY, f64::min),
            "median": median(&mut decode_sorted),
            "mean": mean(&decode_ms),
        },
        "decoded_packets": decoded_packets / iterations,
        "dns_packets": dns_messages,
        "http_messages": http_messages,
    });
    if json_mode {
        stdout_line(&serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into()));
    } else {
        stdout_line(&format!(
            "{}: {} packets / {} bytes over {} iterations",
            capture, packet_count, total_bytes, iterations
        ));
        stdout_line(&format!(
            "  read:   median {:.3} ms (min {:.3} ms)",
            payload["read_ms"]["median"].as_f64().unwrap_or(0.0),
            payload["read_ms"]["min"].as_f64().unwrap_or(0.0)
        ));
        stdout_line(&format!(
            "  decode: median {:.3} ms (min {:.3} ms)",
            payload["decode_ms"]["median"].as_f64().unwrap_or(0.0),
            payload["decode_ms"]["min"].as_f64().unwrap_or(0.0)
        ));
        stdout_line(&format!(
            "  decoded_packets={} dns_packets={} http_messages={}",
            decoded_packets / iterations, dns_messages, http_messages
        ));
    }
}

fn bench_scan(
    path: &PathBuf,
    capture: &str,
    iterations: usize,
    json_mode: bool,
    extra_keywords: &str,
    auto: bool,
) {
    let compiled = compile_default_set(extra_keywords, auto);
    let mut total_ms: Vec<f64> = Vec::with_capacity(iterations);
    let mut decode_ms: Vec<f64> = Vec::with_capacity(iterations);
    let mut scan_ms: Vec<f64> = Vec::with_capacity(iterations);
    let mut packet_count = 0usize;
    let mut hit_events = 0usize;
    let mut flag_events = 0usize;
    let mut snippets = 0usize;

    for _ in 0..iterations {
        let start = Instant::now();
        let mut reader = match PcapReader::open(path) {
            Ok(reader) => reader,
            Err(err) => {
                stderr_line(&format!("读取失败: {err}"));
                std::process::exit(1);
            }
        };
        let mut packets = 0usize;
        let mut hits = 0usize;
        let mut flags = 0usize;
        let mut decode_time = Duration::ZERO;
        let mut scan_time = Duration::ZERO;
        while let Some(item) = reader.next_packet() {
            let packet = match item {
                Ok(packet) => packet,
                Err(err) => {
                    stderr_line(&format!("读取失败: {err}"));
                    std::process::exit(1);
                }
            };
            packets += 1;
            let decode_start = Instant::now();
            let decoded = decode_packet(&packet);
            decode_time += decode_start.elapsed();
            let scan_start = Instant::now();
            let scan = scan_frame_strict(&decoded, &compiled);
            scan_time += scan_start.elapsed();
            for event in &scan.events {
                match event {
                    ScanEvent::Hit { snippet, .. } => {
                        hits += 1;
                        snippets += snippet.len();
                    }
                    ScanEvent::Flag { .. } => flags += 1,
                }
            }
        }
        total_ms.push(start.elapsed().as_secs_f64() * 1000.0);
        decode_ms.push(decode_time.as_secs_f64() * 1000.0);
        scan_ms.push(scan_time.as_secs_f64() * 1000.0);
        packet_count = packets;
        hit_events = hits;
        flag_events = flags;
    }

    let min = |values: &[f64]| values.iter().cloned().fold(f64::INFINITY, f64::min);
    let mut total_sorted = total_ms.clone();
    let mut decode_sorted = decode_ms.clone();
    let mut scan_sorted = scan_ms.clone();
    let payload = json!({
        "mode": "scan",
        "capture": capture,
        "iterations": iterations,
        "patterns": compiled.len(),
        "packets": packet_count,
        "hit_events": hit_events,
        "flag_events": flag_events,
        "snippet_bytes": snippets,
        "total_ms": {
            "min": min(&total_ms),
            "median": median(&mut total_sorted),
        },
        "decode_ms": {
            "min": min(&decode_ms),
            "median": median(&mut decode_sorted),
        },
        "scan_ms": {
            "min": min(&scan_ms),
            "median": median(&mut scan_sorted),
        },
    });
    if json_mode {
        stdout_line(&serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into()));
    } else {
        stdout_line(&format!(
            "{}: {} packets, {} patterns over {} iterations",
            capture, packet_count, compiled.len(), iterations
        ));
        stdout_line(&format!(
            "  total:  median {:.3} ms (min {:.3} ms)",
            payload["total_ms"]["median"].as_f64().unwrap_or(0.0),
            payload["total_ms"]["min"].as_f64().unwrap_or(0.0)
        ));
        stdout_line(&format!(
            "  decode: median {:.3} ms, scan: median {:.3} ms",
            payload["decode_ms"]["median"].as_f64().unwrap_or(0.0),
            payload["scan_ms"]["median"].as_f64().unwrap_or(0.0)
        ));
        stdout_line(&format!("  hit_events={} flag_events={}", hit_events, flag_events));
    }
}

fn bench_views(path: &PathBuf, capture: &str, iterations: usize, json_mode: bool) {
    let mut views_ms: Vec<f64> = Vec::with_capacity(iterations);
    let mut flags_ms: Vec<f64> = Vec::with_capacity(iterations);
    let mut packets = 0usize;
    let mut views_total = 0usize;
    let mut flags_total = 0usize;
    for _ in 0..iterations {
        let mut reader = PcapReader::open(path).expect("open capture");
        let mut vd = Duration::ZERO;
        let mut fd = Duration::ZERO;
        let mut vcount = 0usize;
        let mut fcount = 0usize;
        let mut n = 0usize;
        while let Some(item) = reader.next_packet() {
            let packet = item.expect("packet");
            n += 1;
            let decoded = decode_packet(&packet);
            let raw: &[u8] = if !decoded.udp_payload.is_empty() {
                &decoded.udp_payload
            } else {
                &decoded.tcp_payload
            };
            if raw.is_empty() {
                continue;
            }
            let start = Instant::now();
            let views = decoded_views(raw);
            vd += start.elapsed();
            vcount += views.len();
            for (_, text) in &views {
                let start = Instant::now();
                let flags = find_flags(text);
                fd += start.elapsed();
                fcount += flags.len();
            }
        }
        views_ms.push(vd.as_secs_f64() * 1000.0);
        flags_ms.push(fd.as_secs_f64() * 1000.0);
        packets = n;
        views_total = vcount;
        flags_total = fcount;
    }
    let mut views_sorted = views_ms.clone();
    let mut flags_sorted = flags_ms.clone();
    let payload = json!({
        "mode": "views",
        "capture": capture,
        "iterations": iterations,
        "packets": packets,
        "views": views_total,
        "flags": flags_total,
        "views_ms": {"median": median(&mut views_sorted), "min": views_ms.iter().cloned().fold(f64::INFINITY, f64::min)},
        "flags_ms": {"median": median(&mut flags_sorted), "min": flags_ms.iter().cloned().fold(f64::INFINITY, f64::min)},
    });
    if json_mode {
        stdout_line(&serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into()));
    } else {
        stdout_line(&format!("{}: {} packets, {} views, {} flags", capture, packets, views_total, flags_total));
        stdout_line(&format!("  views: median {:.3} ms, flags: median {:.3} ms",
            payload["views_ms"]["median"].as_f64().unwrap_or(0.0),
            payload["flags_ms"]["median"].as_f64().unwrap_or(0.0)));
    }
}

fn bench_count(path: &PathBuf, capture: &str, iterations: usize, json_mode: bool) {
    let mut ms: Vec<f64> = Vec::with_capacity(iterations);
    let mut frames = 0u64;
    for _ in 0..iterations {
        let start = Instant::now();
        frames = count_frames_fast(path).unwrap_or(0);
        ms.push(start.elapsed().as_secs_f64() * 1000.0);
    }
    let mut sorted = ms.clone();
    let payload = json!({
        "mode": "count",
        "capture": capture,
        "frames": frames,
        "count_ms": {"median": median(&mut sorted), "min": ms.iter().cloned().fold(f64::INFINITY, f64::min)},
    });
    if json_mode { stdout_line(&serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into())); }
    else { stdout_line(&format!("{}: {} frames, count median {:.3} ms", capture, frames, payload["count_ms"]["median"].as_f64().unwrap_or(0.0))); }
}

fn bench_log(
    path: &PathBuf,
    name: &str,
    iterations: usize,
    json_mode: bool,
    features: &str,
) {
    let selected: Vec<&str> = features
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect();
    let output_dir = std::env::temp_dir().join(format!("fnet-bench-log-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&output_dir);
    let config = std::sync::Arc::new(Config::new(Some(output_dir.join("config.ini"))));
    let mut first_ms = 0.0f64;
    let mut cached_ms: Vec<f64> = Vec::with_capacity(iterations.saturating_sub(1));
    let mut feature_ms: Vec<f64> = Vec::with_capacity(iterations);
    let mut records = 0usize;
    let mut format = String::new();
    for index in 0..iterations {
        let start = Instant::now();
        let log = logfile::parse_path_shared(path, logfile::MAX_RECORDS);
        let elapsed = start.elapsed().as_secs_f64() * 1000.0;
        if index == 0 {
            first_ms = elapsed;
            records = log.records.len();
            format = log.format.clone();
        } else {
            cached_ms.push(elapsed);
        }
        drop(log);
        let start = Instant::now();
        for feature in &selected {
            let mut ctx = FeatureContext::new(
                config.clone(),
                std::sync::Arc::new(NullLog),
                None,
                name.to_string(),
                serde_json::Map::new(),
                None,
                CancelToken::new(),
                output_dir.clone(),
                "log".to_string(),
            );
            match *feature {
                "checkBox_61" | "logs.summary" => logs::summary(&mut ctx),
                "checkBox_62" | "logs.entities" => logs::entities(&mut ctx),
                "checkBox_63" | "logs.anomalies" => logs::anomalies(&mut ctx),
                "checkBox_64" | "logs.iocs" => logs::iocs(&mut ctx),
                _ => {}
            }
        }
        feature_ms.push(start.elapsed().as_secs_f64() * 1000.0);
    }
    let _ = std::fs::remove_dir_all(&output_dir);
    let mut cached_sorted = cached_ms.clone();
    let mut feature_sorted = feature_ms.clone();
    let payload = json!({
        "mode": "log",
        "input": name,
        "features": selected,
        "iterations": iterations,
        "format": format,
        "records": records,
        "first_parse_ms": first_ms,
        "cached_ms": {
            "median": median(&mut cached_sorted),
            "min": cached_ms.iter().cloned().fold(f64::INFINITY, f64::min),
        },
        "features_ms": {
            "median": median(&mut feature_sorted),
            "min": feature_ms.iter().cloned().fold(f64::INFINITY, f64::min),
        },
    });
    if json_mode {
        stdout_line(&serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into()));
    } else {
        stdout_line(&format!(
            "{}: format={} records={} first_parse={:.3} ms cached={:.3} ms features={:.3} ms",
            name,
            format,
            records,
            first_ms,
            payload["cached_ms"]["median"].as_f64().unwrap_or(0.0),
            payload["features_ms"]["median"].as_f64().unwrap_or(0.0),
        ));
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mut target: Option<String> = None;
    let mut iterations: usize = 5;
    let mut json_mode = false;
    let mut mode = "read".to_string();
    let mut keywords = String::new();
    let mut auto = true;
    let mut features = String::new();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--iterations" | "-n" => {
                if let Some(value) = args.next() {
                    iterations = value.parse::<usize>().unwrap_or(5).max(1);
                }
            }
            "--json" => json_mode = true,
            "--mode" | "-m" => {
                if let Some(value) = args.next() {
                    mode = value;
                }
            }
            "--keywords" | "-k" => {
                if let Some(value) = args.next() {
                    keywords = value;
                }
            }
            "--no-auto" => auto = false,
            "--features" => {
                if let Some(value) = args.next() {
                    features = value;
                }
            }
            "--help" | "-h" => {
                stdout_line(
                    "用法: fnet-bench <capture|log> [--iterations N] [--json] [--mode read|scan|log] [--keywords K]",
                );
                return;
            }
            other => {
                if target.is_none() {
                    target = Some(other.to_string());
                }
            }
        }
    }
    let Some(target) = target else {
        stderr_line(
            "用法: fnet-bench <capture|log> [--iterations N] [--json] [--mode read|scan|log] [--keywords K]",
        );
        std::process::exit(2);
    };
    let path = PathBuf::from(&target);
    if !path.is_file() {
        stderr_line(&format!("输入文件不存在: {}", path.display()));
        std::process::exit(2);
    }
    match mode.as_str() {
        "read" => bench_read(&path, &target, iterations, json_mode),
        "scan" => bench_scan(&path, &target, iterations, json_mode, &keywords, auto),
        "log" => bench_log(&path, &target, iterations, json_mode, &features),
        "views" => bench_views(&path, &target, iterations, json_mode),
        "count" => bench_count(&path, &target, iterations, json_mode),
        other => {
            stderr_line(&format!("未知模式: {other}（可选 read|scan|log|views）"));
            std::process::exit(2);
        }
    }
}
