//! ARP analysis: IP/MAC conflicts, gratuitous ARP and spoofing indicators.
//!
//! Port of ``fnet/features/arp.py``.

use fnet_core::context::FeatureContext;

use crate::common::{table, tshark_rows};
use crate::util::OrderedMap;

pub const FIELDS: &[&str] = &[
    "frame.number",
    "arp.opcode",
    "arp.src.hw_mac",
    "arp.src.proto_ipv4",
    "arp.dst.hw_mac",
    "arp.dst.proto_ipv4",
];

pub fn analyze(ctx: &mut FeatureContext) {
    let fields: Vec<String> = FIELDS.iter().map(|item| item.to_string()).collect();
    let rows = tshark_rows(ctx, &fields, "arp", 100_000, None);
    if rows.is_empty() {
        ctx.report("没有发现 ARP 流量", "warn");
        return;
    }
    table(ctx, "ARP 报文", &fields, &rows, 200, 160);

    let mut opcodes: OrderedMap<String, i64> = OrderedMap::new();
    let mut ip_to_macs: OrderedMap<String, Vec<String>> = OrderedMap::new();
    let mut mac_to_ips: OrderedMap<String, Vec<String>> = OrderedMap::new();
    let mut gratuitous: Vec<Vec<String>> = Vec::new();
    for row in &rows {
        let mut padded = row.clone();
        padded.resize(FIELDS.len(), String::new());
        let frame = padded[0].clone();
        let _ = frame;
        let opcode = padded[1].clone();
        let src_mac = padded[2].clone();
        let src_ip = padded[3].clone();
        let dst_mac = padded[4].clone();
        let _ = dst_mac;
        let dst_ip = padded[5].clone();
        if let Some(count) = opcodes.get_mut(&opcode) {
            *count += 1;
        } else {
            opcodes.insert(opcode, 1);
        }
        if !src_ip.is_empty() && !src_mac.is_empty() {
            let mac = src_mac.to_lowercase();
            let macs = ip_to_macs.get_or_insert_with(src_ip.clone(), Vec::new);
            if !macs.iter().any(|item| item == &mac) {
                macs.push(mac.clone());
            }
            let ips = mac_to_ips.get_or_insert_with(mac, Vec::new);
            if !ips.iter().any(|item| item == &src_ip) {
                ips.push(src_ip.clone());
            }
        }
        if !src_ip.is_empty() && !dst_ip.is_empty() && src_ip == dst_ip {
            gratuitous.push(padded);
        }
    }
    let mut opcode_items: Vec<(String, i64)> = opcodes
        .iter()
        .map(|(key, value)| (key.clone(), *value))
        .collect();
    opcode_items.sort_by(|a, b| b.1.cmp(&a.1));
    let parts: Vec<String> = opcode_items
        .into_iter()
        .map(|(key, count)| format!("{key}={count}"))
        .collect();
    ctx.report(&format!("操作码统计: {}", parts.join(", ")), "info");

    let spoofed: Vec<(String, Vec<String>)> = ip_to_macs
        .iter()
        .filter(|(_, macs)| macs.len() > 1)
        .map(|(ip, macs)| {
            let mut sorted = macs.clone();
            sorted.sort();
            (ip.clone(), sorted)
        })
        .collect();
    if !spoofed.is_empty() {
        ctx.report("===== 同一 IP 对应多个 MAC（疑似 ARP 欺骗） =====", "warn");
        for (ip, macs) in spoofed.iter().take(50) {
            ctx.report(&format!("{ip}: {}", macs.join(", ")), "warn");
        }
    }
    let multi: Vec<(String, Vec<String>)> = mac_to_ips
        .iter()
        .filter(|(_, ips)| ips.len() > 1)
        .map(|(mac, ips)| {
            let mut sorted = ips.clone();
            sorted.sort();
            (mac.clone(), sorted)
        })
        .collect();
    if !multi.is_empty() {
        ctx.report("===== 同一 MAC 声明多个 IP（可能是网关/扫描器） =====", "warn");
        for (mac, ips) in multi.iter().take(50) {
            ctx.report(
                &format!("{mac}: {}", ips.iter().take(20).cloned().collect::<Vec<_>>().join(", ")),
                "warn",
            );
        }
    }
    if !gratuitous.is_empty() {
        ctx.report(
            &format!("===== 免费 ARP {} 条 =====", gratuitous.len()),
            "warn",
        );
        for row in gratuitous.iter().take(30) {
            ctx.report(&row.join(" | "), "warn");
        }
    }
    if spoofed.is_empty() && multi.is_empty() {
        ctx.report("未发现明显的 ARP 冲突", "good");
    }
    ctx.set_progress(100);
}
