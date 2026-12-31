//! Micro-benchmark harness for the native Rust pcap reader/decoder.
//!
//! Usage: ``fnet-bench <capture> [--iterations N] [--json]``

use std::path::PathBuf;
use std::time::Instant;

use fnet_core::pcap::{decode_packet, extract_http_messages, parse_dns, read_packets};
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

fn main() {
    let mut args = std::env::args().skip(1);
    let mut capture: Option<String> = None;
    let mut iterations: usize = 5;
    let mut json_mode = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--iterations" | "-n" => {
                if let Some(value) = args.next() {
                    iterations = value.parse::<usize>().unwrap_or(5).max(1);
                }
            }
            "--json" => json_mode = true,
            "--help" | "-h" => {
                println!("用法: fnet-bench <capture> [--iterations N] [--json]");
                return;
            }
            other => {
                if capture.is_none() {
                    capture = Some(other.to_string());
                }
            }
        }
    }
    let Some(capture) = capture else {
        eprintln!("用法: fnet-bench <capture> [--iterations N] [--json]");
        std::process::exit(2);
    };
    let path = PathBuf::from(&capture);
    if !path.is_file() {
        eprintln!("输入文件不存在: {}", path.display());
        std::process::exit(2);
    }

    let mut read_ms: Vec<f64> = Vec::with_capacity(iterations);
    let mut decode_ms: Vec<f64> = Vec::with_capacity(iterations);
    let mut packet_count = 0usize;
    let mut total_bytes = 0u64;
    let mut dns_messages = 0usize;
    let mut http_messages = 0usize;
    let mut decoded_packets = 0usize;

    for _ in 0..iterations {
        let start = Instant::now();
        let packets = match read_packets(&path) {
            Ok(packets) => packets,
            Err(err) => {
                eprintln!("读取失败: {err}");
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
            if parse_dns(&packet.data).is_some() {
                dns += 1;
            }
            http += extract_http_messages(&packet.data).len();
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
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into())
        );
    } else {
        println!(
            "{}: {} packets / {} bytes over {} iterations",
            capture, packet_count, total_bytes, iterations
        );
        println!(
            "  read:   median {:.3} ms (min {:.3} ms)",
            payload["read_ms"]["median"].as_f64().unwrap_or(0.0),
            payload["read_ms"]["min"].as_f64().unwrap_or(0.0)
        );
        println!(
            "  decode: median {:.3} ms (min {:.3} ms)",
            payload["decode_ms"]["median"].as_f64().unwrap_or(0.0),
            payload["decode_ms"]["min"].as_f64().unwrap_or(0.0)
        );
        println!(
            "  decoded_packets={} dns_packets={} http_messages={}",
            decoded_packets / iterations, dns_messages, http_messages
        );
    }
}
