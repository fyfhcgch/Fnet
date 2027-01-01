//! Parser and rule-engine robustness tests: malformed captures, truncated
//! records, hostile DNS/HTTP/packet bytes, log edge cases and rule limits.
//!
//! Every case asserts a concrete error/empty result instead of relying on
//! panics, so the suite catches regressions in error handling.

use std::fs;
use std::io::Write;

use fnet_core::codec;
use fnet_core::logfile::{self, MAX_CSV_FIELDS, MAX_LINE, MAX_RECORDS};
use fnet_core::pcap::{
    count_frames_fast, count_packets, decode_packet, extract_http_messages, file_magic,
    file_magic_bytes, hex_to_bytes, parse_dns, parse_http, printable_ratio, read_packets,
    scan_transport, Packet, PcapError, PcapReader,
};
use fnet_core::rules::{
    self, load_rules, match_text, parse_json, parse_line_rules, parse_rules, parse_yara,
    scan_rows, MAX_MATCHES, MAX_RULE_FILE, MAX_RULES,
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn write_classic_header(buf: &mut Vec<u8>, magic: [u8; 4], linktype: u32) {
    buf.extend_from_slice(&magic);
    buf.extend_from_slice(&2u16.to_le_bytes());
    buf.extend_from_slice(&4u16.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&65535u32.to_le_bytes());
    buf.extend_from_slice(&linktype.to_le_bytes());
}

fn write_classic_record(buf: &mut Vec<u8>, ts_sec: u32, ts_frac: u32, data: &[u8]) {
    buf.extend_from_slice(&ts_sec.to_le_bytes());
    buf.extend_from_slice(&ts_frac.to_le_bytes());
    buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
    buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
    buf.extend_from_slice(data);
}

fn classic_pcap(records: &[&[u8]]) -> Vec<u8> {
    let mut buf = Vec::new();
    write_classic_header(&mut buf, [0xd4, 0xc3, 0xb2, 0xa1], 1);
    for record in records {
        write_classic_record(&mut buf, 100, 250_000, record);
    }
    buf
}

fn pcapng_shb() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0x1A2B3C4Du32.to_le_bytes());
    body.extend_from_slice(&1u16.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&(-1i64).to_le_bytes());
    let total = 12 + body.len() as u32;
    let mut buf = Vec::new();
    buf.extend_from_slice(&0x0A0D0D0Au32.to_le_bytes());
    buf.extend_from_slice(&total.to_le_bytes());
    buf.extend_from_slice(&body);
    buf.extend_from_slice(&total.to_le_bytes());
    buf
}

fn pcapng_block(block_type: u32, body: &[u8]) -> Vec<u8> {
    let mut padded = body.to_vec();
    while padded.len() % 4 != 0 {
        padded.push(0);
    }
    let total = 12 + padded.len() as u32;
    let mut buf = Vec::new();
    buf.extend_from_slice(&block_type.to_le_bytes());
    buf.extend_from_slice(&total.to_le_bytes());
    buf.extend_from_slice(&padded);
    buf.extend_from_slice(&total.to_le_bytes());
    buf
}

fn packet(linktype: u32, data: &[u8]) -> Packet {
    Packet {
        frame: 1,
        timestamp: 0.0,
        ts_sec: 0,
        ts_nsec: 0,
        linktype,
        data: data.to_vec(),
        orig_len: data.len() as u32,
        interface: 0,
    }
}

fn ethernet_ipv4(protocol: u8, transport: &[u8]) -> Vec<u8> {
    let mut frame = vec![0u8; 12];
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    let total = (20 + transport.len()) as u16;
    frame.extend_from_slice(&[0x45, 0x00]);
    frame.extend_from_slice(&total.to_be_bytes());
    frame.extend_from_slice(&[0, 0, 0x40, 0, 64, protocol, 0, 0]);
    frame.extend_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
    frame.extend_from_slice(transport);
    frame
}

fn ipv6_packet(next_header: u8, payload_len: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0u8; 12];
    frame.extend_from_slice(&0x86ddu16.to_be_bytes());
    let mut ip = vec![0u8; 40];
    ip[0] = 0x60;
    ip[4..6].copy_from_slice(&payload_len.to_be_bytes());
    ip[6] = next_header;
    ip[7] = 64;
    ip[8..24].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    ip[24..40].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    frame.extend_from_slice(&ip);
    frame.extend_from_slice(payload);
    frame
}

fn dns_header(id: u16, flags: u16, qd: u16, an: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&qd.to_be_bytes());
    out.extend_from_slice(&an.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out
}

// ---------------------------------------------------------------------------
// Classic pcap / pcapng
// ---------------------------------------------------------------------------

#[test]
fn classic_pcap_empty_truncated_and_hostile_lengths() {
    let dir = tempfile::tempdir().unwrap();

    let empty = dir.path().join("empty.pcap");
    fs::write(&empty, b"").unwrap();
    assert!(matches!(
        PcapReader::open(&empty),
        Err(PcapError::InvalidFormat(message)) if message.contains("文件为空或过短")
    ));
    assert!(read_packets(&empty).is_err());
    assert_eq!(count_packets(&empty), 0);
    assert_eq!(count_frames_fast(&empty), None);
    assert!(scan_transport(&empty).is_none());

    let short = dir.path().join("short.pcap");
    fs::write(&short, [0xd4, 0xc3, 0xb2, 0xa1]).unwrap();
    assert!(matches!(
        PcapReader::open(&short),
        Err(PcapError::InvalidFormat(message)) if message.contains("全局头不完整")
    ));

    let unknown = dir.path().join("unknown.pcap");
    fs::write(&unknown, b"NOPE0123456789abcdefghijklmnop").unwrap();
    assert!(matches!(
        PcapReader::open(&unknown),
        Err(PcapError::InvalidFormat(message)) if message.contains("未知的抓包魔数")
    ));

    // Valid global header followed by a truncated record header.
    let mut header = Vec::new();
    write_classic_header(&mut header, [0xd4, 0xc3, 0xb2, 0xa1], 1);
    let truncated_header = dir.path().join("truncated_header.pcap");
    let mut bytes = header.clone();
    bytes.extend_from_slice(&[0u8; 8]);
    fs::write(&truncated_header, &bytes).unwrap();
    let mut reader = PcapReader::open(&truncated_header).unwrap();
    match reader.next_packet() {
        Some(Err(PcapError::InvalidFormat(message))) => {
            assert!(message.contains("记录头被截断"), "{message}");
        }
        other => panic!("expected truncated record header error, got {other:?}"),
    }
    assert!(reader.next_packet().is_none());

    // Hostile incl_len larger than the 256 MiB guard.
    let huge_len = dir.path().join("huge_len.pcap");
    let mut bytes = header.clone();
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&u32::MAX.to_le_bytes());
    bytes.extend_from_slice(&u32::MAX.to_le_bytes());
    fs::write(&huge_len, &bytes).unwrap();
    let mut reader = PcapReader::open(&huge_len).unwrap();
    match reader.next_packet() {
        Some(Err(PcapError::InvalidFormat(message))) => {
            assert!(message.contains("记录长度异常"), "{message}");
        }
        other => panic!("expected length guard error, got {other:?}"),
    }
    assert_eq!(count_frames_fast(&huge_len), None);
    assert!(scan_transport(&huge_len).is_none());

    // incl_len says 100 bytes, only 5 bytes are present.
    let short_payload = dir.path().join("short_payload.pcap");
    let mut bytes = header.clone();
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&100u32.to_le_bytes());
    bytes.extend_from_slice(&100u32.to_le_bytes());
    bytes.extend_from_slice(b"12345");
    fs::write(&short_payload, &bytes).unwrap();
    let mut reader = PcapReader::open(&short_payload).unwrap();
    assert!(matches!(reader.next_packet(), Some(Err(PcapError::Io(_)))));

    // Valid packet followed by trailing garbage.
    let mut arp_frame = vec![0u8; 12];
    arp_frame.extend_from_slice(&0x0806u16.to_be_bytes());
    arp_frame.extend_from_slice(&[0u8; 28]);
    let trailing = dir.path().join("trailing.pcap");
    let mut bytes = classic_pcap(&[&arp_frame]);
    bytes.extend_from_slice(&[1, 2, 3, 4, 5]);
    fs::write(&trailing, &bytes).unwrap();
    let mut reader = PcapReader::open(&trailing).unwrap();
    assert!(reader.next_packet().unwrap().is_ok());
    assert!(matches!(
        reader.next_packet(),
        Some(Err(PcapError::InvalidFormat(message))) if message.contains("记录头被截断")
    ));
    assert!(read_packets(&trailing).is_err());
    assert_eq!(count_packets(&trailing), 1);
    assert_eq!(count_frames_fast(&trailing), None);
    assert!(scan_transport(&trailing).is_none());

    // Nanosecond little-endian magic still decodes timestamps.
    let nanos = dir.path().join("nanos.pcap");
    let mut bytes = Vec::new();
    write_classic_header(&mut bytes, [0x4d, 0x3c, 0xb2, 0xa1], 1);
    write_classic_record(&mut bytes, 100, 500_000_000, b"xyz");
    fs::write(&nanos, &bytes).unwrap();
    let packets = read_packets(&nanos).unwrap();
    assert_eq!(packets.len(), 1);
    assert!((packets[0].timestamp - 100.5).abs() < 1e-9);
    assert_eq!(packets[0].ts_nsec, 500_000_000);
}

#[test]
fn pcapng_truncated_and_malformed_blocks() {
    let dir = tempfile::tempdir().unwrap();
    let write = |name: &str, bytes: &[u8]| {
        let path = dir.path().join(name);
        fs::write(&path, bytes).unwrap();
        path
    };

    // Only the SHB magic.
    let only_magic = write("only_magic.pcapng", &[0x0a, 0x0d, 0x0d, 0x0a]);
    let mut reader = PcapReader::open(&only_magic).unwrap();
    assert!(matches!(reader.next_packet(), Some(Err(PcapError::Io(_)))));

    // Invalid byte-order magic.
    let mut bad_bom = vec![0x0a, 0x0d, 0x0d, 0x0a];
    bad_bom.extend_from_slice(&28u32.to_le_bytes());
    bad_bom.extend_from_slice(&[0, 0, 0, 0]);
    bad_bom.extend_from_slice(&[0u8; 16]);
    let bad_bom = write("bad_bom.pcapng", &bad_bom);
    let mut reader = PcapReader::open(&bad_bom).unwrap();
    assert!(matches!(
        reader.next_packet(),
        Some(Err(PcapError::InvalidFormat(message))) if message.contains("字节序魔数无效")
    ));

    // SHB length below the minimum of 28.
    let mut tiny_shb = vec![0x0a, 0x0d, 0x0d, 0x0a];
    tiny_shb.extend_from_slice(&4u32.to_le_bytes());
    tiny_shb.extend_from_slice(&0x1A2B3C4Du32.to_le_bytes());
    let tiny_shb = write("tiny_shb.pcapng", &tiny_shb);
    let mut reader = PcapReader::open(&tiny_shb).unwrap();
    assert!(matches!(
        reader.next_packet(),
        Some(Err(PcapError::InvalidFormat(message))) if message.contains("SHB 长度异常")
    ));

    // Block total_len smaller than 12.
    let mut small_block = pcapng_shb();
    small_block.extend_from_slice(&6u32.to_le_bytes());
    small_block.extend_from_slice(&4u32.to_le_bytes());
    let small_block = write("small_block.pcapng", &small_block);
    let mut reader = PcapReader::open(&small_block).unwrap();
    assert!(matches!(
        reader.next_packet(),
        Some(Err(PcapError::InvalidFormat(message))) if message.contains("块长度异常")
    ));

    // Block total_len beyond the 256 MiB guard.
    let mut huge_block = pcapng_shb();
    huge_block.extend_from_slice(&6u32.to_le_bytes());
    huge_block.extend_from_slice(&(300u32 * 1024 * 1024).to_le_bytes());
    let huge_block = write("huge_block.pcapng", &huge_block);
    let mut reader = PcapReader::open(&huge_block).unwrap();
    assert!(matches!(
        reader.next_packet(),
        Some(Err(PcapError::InvalidFormat(message))) if message.contains("块长度异常")
    ));

    // Trailing block length mismatch.
    let mut mismatch = pcapng_shb();
    mismatch.extend_from_slice(&1u32.to_le_bytes());
    mismatch.extend_from_slice(&12u32.to_le_bytes());
    mismatch.extend_from_slice(&99u32.to_le_bytes());
    let mismatch = write("mismatch.pcapng", &mismatch);
    let mut reader = PcapReader::open(&mismatch).unwrap();
    assert!(matches!(
        reader.next_packet(),
        Some(Err(PcapError::InvalidFormat(message))) if message.contains("块尾长度不匹配")
    ));

    // EPB claiming more captured bytes than its body: skipped, no panic.
    let mut epb_bad = pcapng_shb();
    let mut idb_body = Vec::new();
    idb_body.extend_from_slice(&1u16.to_le_bytes());
    idb_body.extend_from_slice(&0u16.to_le_bytes());
    idb_body.extend_from_slice(&65535u32.to_le_bytes());
    epb_bad.extend_from_slice(&pcapng_block(1, &idb_body));
    let mut epb_body = Vec::new();
    epb_body.extend_from_slice(&0u32.to_le_bytes());
    epb_body.extend_from_slice(&0u32.to_le_bytes());
    epb_body.extend_from_slice(&0u32.to_le_bytes());
    epb_body.extend_from_slice(&100u32.to_le_bytes());
    epb_body.extend_from_slice(&100u32.to_le_bytes());
    epb_bad.extend_from_slice(&pcapng_block(6, &epb_body));
    let epb_bad = write("epb_bad.pcapng", &epb_bad);
    let packets = read_packets(&epb_bad).unwrap();
    assert!(packets.is_empty());

    // SPB with orig_len = u32::MAX and a tiny body is clamped to the body.
    let mut spb = pcapng_shb();
    spb.extend_from_slice(&pcapng_block(1, &idb_body));
    let mut spb_body = Vec::new();
    spb_body.extend_from_slice(&u32::MAX.to_le_bytes());
    spb_body.push(b'x');
    spb.extend_from_slice(&pcapng_block(3, &spb_body));
    let spb = write("spb.pcapng", &spb);
    let packets = read_packets(&spb).unwrap();
    assert_eq!(packets.len(), 1);
    assert_eq!(packets[0].data[0], b'x');
    assert!(packets[0].data.len() <= 4);
    assert_eq!(packets[0].orig_len, u32::MAX);

    // Unknown block types are skipped; truncated trailing block errors.
    let mut unknown = pcapng_shb();
    unknown.extend_from_slice(&pcapng_block(0x1234, b"opaque"));
    let unknown = write("unknown_block.pcapng", &unknown);
    assert!(read_packets(&unknown).unwrap().is_empty());
}

// ---------------------------------------------------------------------------
// Packet / DNS / HTTP decoding
// ---------------------------------------------------------------------------

#[test]
fn malformed_packet_bytes_decode_without_panic() {
    for linktype in [1u32, 101, 113, 228, 999] {
        for len in 0..=64usize {
            let data: Vec<u8> = (0..len)
                .map(|index| ((index * 37 + 11) % 256) as u8)
                .collect();
            let decoded = decode_packet(&packet(linktype, &data));
            assert!(!decoded.protocol.is_empty(), "linktype={linktype} len={len}");
            assert!(decoded.payload.len() <= data.len());
            assert!(decoded.tcp_payload.len() <= data.len());
            assert!(decoded.udp_payload.len() <= data.len());
        }
    }

    // Truncated Ethernet frame.
    let decoded = decode_packet(&packet(1, &[1, 2, 3, 4, 5]));
    assert_eq!(decoded.protocol, "Ethernet");
    assert_eq!(decoded.payload, vec![1, 2, 3, 4, 5]);

    // VLAN header cut off mid-way.
    let mut vlan = vec![0u8; 12];
    vlan.extend_from_slice(&0x8100u16.to_be_bytes());
    vlan.extend_from_slice(&[0, 0]);
    let decoded = decode_packet(&packet(1, &vlan));
    assert_eq!(decoded.protocol, "DATA");

    // Ethernet + truncated IPv4 (1 byte), bad IHL, truncated TCP/UDP/ICMP.
    let mut eth_ip = vec![0u8; 12];
    eth_ip.extend_from_slice(&0x0800u16.to_be_bytes());
    eth_ip.push(0x45);
    assert_eq!(decode_packet(&packet(1, &eth_ip)).protocol, "IPv4");
    let mut bad_ihl = eth_ip.clone();
    bad_ihl.extend_from_slice(&[0u8; 19]);
    bad_ihl[14] = 0x40; // IHL = 0
    assert_eq!(decode_packet(&packet(1, &bad_ihl)).protocol, "IPv4");
    bad_ihl[14] = 0x4f; // IHL = 60 > 20 bytes
    assert_eq!(decode_packet(&packet(1, &bad_ihl)).protocol, "IPv4");

    // TCP with data offset 0 and data offset 60 (> len).
    let mut tcp = vec![0u8; 20];
    tcp[0..2].copy_from_slice(&1234u16.to_be_bytes());
    tcp[2..4].copy_from_slice(&80u16.to_be_bytes());
    let mut frame = ethernet_ipv4(6, &tcp);
    let decoded = decode_packet(&packet(1, &frame));
    assert_eq!(decoded.protocol, "TCP");
    assert_eq!(decoded.src_port, Some(1234));
    assert_eq!(decoded.dst_port, Some(80));
    assert!(decoded.tcp_payload.is_empty());
    tcp[12] = 0xf0;
    frame = ethernet_ipv4(6, &tcp);
    let decoded = decode_packet(&packet(1, &frame));
    assert_eq!(decoded.protocol, "TCP");
    assert!(decoded.payload.is_empty());

    // TCP with payload and HTTP-looking bytes but truncated headers.
    let decoded = decode_packet(&packet(
        1,
        &ethernet_ipv4(6, &{
            let mut t = vec![0u8; 20];
            t[12] = 0x50;
            t.extend_from_slice(b"GET / HTTP/1.1\r\nHost: x");
            t
        }),
    ));
    assert_eq!(decoded.protocol, "TCP");
    assert!(decoded.http.is_none());

    // UDP length field zero / larger than data, and DNS port with garbage.
    let mut udp = vec![0u8; 8];
    udp[0..2].copy_from_slice(&5353u16.to_be_bytes());
    udp[2..4].copy_from_slice(&53u16.to_be_bytes());
    udp.extend_from_slice(&[0, 1, 2, 3]);
    let decoded = decode_packet(&packet(1, &ethernet_ipv4(17, &udp)));
    assert_eq!(decoded.protocol, "UDP");
    assert_eq!(decoded.payload, vec![0, 1, 2, 3]);

    // ICMP shorter than 8 bytes.
    let decoded = decode_packet(&packet(1, &ethernet_ipv4(1, &[8, 0, 1])));
    assert_eq!(decoded.protocol, "ICMP");

    // IPv6 with huge payload length, extension header loop and fragments.
    let decoded = decode_packet(&packet(1, &ipv6_packet(6, 65535, &[0u8; 4])));
    assert_eq!(decoded.protocol, "TCP");
    let mut ext_loop = vec![0u8; 80];
    ext_loop[0] = 0; // next header = hop-by-hop again
    let decoded = decode_packet(&packet(1, &ipv6_packet(0, 80, &ext_loop)));
    assert_eq!(decoded.protocol, "IPv6");
    let mut frag = vec![0u8; 12];
    frag[0] = 17; // next header UDP
    frag[2..4].copy_from_slice(&0x0008u16.to_be_bytes()); // non-zero fragment offset
    let decoded = decode_packet(&packet(1, &ipv6_packet(44, 12, &frag)));
    assert_eq!(decoded.protocol, "IPv6");
    let mut frag_first = vec![0u8; 12];
    frag_first[0] = 17;
    let decoded = decode_packet(&packet(1, &ipv6_packet(44, 12, &frag_first)));
    assert_eq!(decoded.protocol, "UDP");

    // ARP short frame.
    let mut arp = vec![0u8; 12];
    arp.extend_from_slice(&0x0806u16.to_be_bytes());
    arp.extend_from_slice(&[0u8; 5]);
    let decoded = decode_packet(&packet(1, &arp));
    assert_eq!(decoded.protocol, "ARP");
    assert_eq!(decoded.info, "ARP");

    // Raw IP link types with empty/short frames.
    assert_eq!(decode_packet(&packet(101, &[])).protocol, "Ethernet");
    assert_eq!(decode_packet(&packet(101, &[0x45])).protocol, "IPv4");
    assert_eq!(decode_packet(&packet(113, &[0u8; 4])).protocol, "Ethernet");
    assert_eq!(decode_packet(&packet(999, b"raw")).protocol, "DATA");
}

#[test]
fn malformed_dns_and_http_inputs() {
    assert!(parse_dns(&[]).is_none());
    assert!(parse_dns(&[0u8; 11]).is_none());
    assert!(parse_dns(&dns_header(1, 0x0100, 65, 0)).is_none());
    assert!(parse_dns(&dns_header(1, 0x8180, 0, 1025)).is_none());

    // Compression pointer pointing to itself must terminate quickly.
    let mut self_pointer = dns_header(1, 0x0100, 1, 0);
    self_pointer.extend_from_slice(&[0xC0, 0x0C]);
    self_pointer.extend_from_slice(&1u16.to_be_bytes());
    self_pointer.extend_from_slice(&1u16.to_be_bytes());
    assert!(parse_dns(&self_pointer).is_none());

    // Out-of-range pointer and oversized label.
    let mut bad_pointer = dns_header(1, 0x0100, 1, 0);
    bad_pointer.extend_from_slice(&[0xC0, 0xFF]);
    assert!(parse_dns(&bad_pointer).is_none());
    let mut bad_label = dns_header(1, 0x0100, 1, 0);
    bad_label.extend_from_slice(&[200, b'a', b'b']);
    assert!(parse_dns(&bad_label).is_none());

    // More than 128 labels is rejected.
    let mut many_labels = dns_header(1, 0x0100, 1, 0);
    for _ in 0..130 {
        many_labels.push(1);
        many_labels.push(b'a');
    }
    many_labels.push(0);
    many_labels.extend_from_slice(&[0, 1, 0, 1]);
    assert!(parse_dns(&many_labels).is_none());

    // Question truncated before qtype/qclass.
    let mut truncated_question = dns_header(1, 0x0100, 1, 0);
    truncated_question.extend_from_slice(&[1, b'a', 0, 0]);
    assert!(parse_dns(&truncated_question).is_none());

    // TXT answer with a length prefix exceeding the record data.
    let mut txt = dns_header(0x1234, 0x8180, 0, 1);
    txt.push(0); // root name
    txt.extend_from_slice(&16u16.to_be_bytes());
    txt.extend_from_slice(&1u16.to_be_bytes());
    txt.extend_from_slice(&60u32.to_be_bytes());
    txt.extend_from_slice(&3u16.to_be_bytes());
    txt.extend_from_slice(&[10, b'a', b'b']);
    let message = parse_dns(&txt).unwrap();
    assert!(message.is_response);
    assert_eq!(message.answers.len(), 1);
    assert_eq!(message.answers[0].data, "");

    // A record with rdlen 3 falls back to hex instead of panicking.
    let mut a_bad = dns_header(0x1234, 0x8180, 0, 1);
    a_bad.push(0);
    a_bad.extend_from_slice(&1u16.to_be_bytes());
    a_bad.extend_from_slice(&1u16.to_be_bytes());
    a_bad.extend_from_slice(&60u32.to_be_bytes());
    a_bad.extend_from_slice(&3u16.to_be_bytes());
    a_bad.extend_from_slice(&[1, 2, 3]);
    let message = parse_dns(&a_bad).unwrap();
    assert_eq!(message.answers[0].data, "010203");

    // HTTP parser edge cases.
    assert!(parse_http(b"").is_none());
    assert!(parse_http(b"GET / HTTP/1.1").is_none());
    assert!(parse_http(b"HTTP/1.1 abc OK\r\n\r\n").is_none());
    assert!(parse_http(b"get / HTTP/1.1\r\n\r\n").is_none());
    assert!(parse_http(b"GET / HTTP/1.1\r\nX: \xff\xfe\r\n\r\n").is_none());

    let request = parse_http(b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    assert!(request.is_request);
    assert_eq!(request.method, "GET");
    assert_eq!(request.uri, "/a");
    assert_eq!(request.host(), "x");
    assert_eq!(request.full_uri(), "http://x/a");

    let lf_only = parse_http(b"GET /lf HTTP/1.0\n\n").unwrap();
    assert_eq!(lf_only.uri, "/lf");

    let response =
        parse_http(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhelloWORLD").unwrap();
    assert!(!response.is_request);
    assert_eq!(response.status_code, 200);
    assert_eq!(response.reason, "OK");
    assert_eq!(response.body, b"hello");

    let huge_length =
        parse_http(b"HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\nabc").unwrap();
    assert_eq!(huge_length.body, b"abc");

    let zero_length =
        parse_http(b"HTTP/1.0 204\r\nContent-Length: 0\r\n\r\n").unwrap();
    assert_eq!(zero_length.status_code, 204);
    assert_eq!(zero_length.reason, "");
    assert!(zero_length.body.is_empty());

    let mut double = b"GET /one HTTP/1.1\r\nContent-Length: 0\r\n\r\n".to_vec();
    double.extend_from_slice(b"GET /two HTTP/1.1\r\nContent-Length: 0\r\n\r\n");
    let messages = extract_http_messages(&double);
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[1].uri, "/two");
    assert!(extract_http_messages(b"\x00\x01\x02").is_empty());
    assert!(extract_http_messages(b"   \r\n").is_empty());

    // Small helpers with empty/hostile inputs.
    assert_eq!(hex_to_bytes(""), Vec::<u8>::new());
    assert_eq!(hex_to_bytes("0xzz"), Vec::<u8>::new());
    assert_eq!(printable_ratio(&[]), 0.0);
    assert_eq!(file_magic_bytes(&[]), "binary");
    assert_eq!(file_magic_bytes(b"\x89PNG\r\n\x1a\n"), "PNG image");
    assert_eq!(file_magic_bytes(&[0u8, 1, 2, 3]), "binary");
    assert_eq!(file_magic("/definitely/no/such/file"), "unknown");
    let dir = tempfile::tempdir().unwrap();
    let big = dir.path().join("big.bin");
    fs::write(&big, vec![0u8; 4096]).unwrap();
    assert_eq!(file_magic(&big), "binary");
}

// ---------------------------------------------------------------------------
// Log parsing
// ---------------------------------------------------------------------------

#[test]
fn logfile_parsing_handles_empty_long_non_utf8_and_mixed_lines() {
    let empty = logfile::parse_text("", "empty.log");
    assert_eq!(empty.format, "plain");
    assert!(empty.records.is_empty());
    assert_eq!(empty.total_lines, 0);
    assert_eq!(empty.skipped, 0);
    assert!(empty.fields().is_empty());
    assert_eq!(empty.timespan(), (String::new(), String::new(), 0.0));
    assert!(empty.levels().is_empty());
    assert!(empty.sources().is_empty());

    // BOM-prefixed blank lines are skipped, not treated as records.
    let blank = logfile::parse_text("\u{feff}\n\n   \n", "blank.log");
    assert!(blank.records.is_empty());
    assert_eq!(blank.total_lines, 3);
    assert_eq!(blank.skipped, 3);

    // Mixed CRLF and LF endings.
    let mixed = logfile::parse_text(
        "2026-01-02T03:04:05Z info first\r\n2026-01-02T03:04:05Z warn second\n",
        "mixed.log",
    );
    assert_eq!(mixed.records.len(), 2);
    assert_eq!(mixed.records[0].raw, "2026-01-02T03:04:05Z info first");
    assert_eq!(mixed.records[0].level, "");
    assert_eq!(mixed.records[1].level, "warn");
    assert_eq!(mixed.levels().get("info"), Some(&1));
    let (first, last, span) = mixed.timespan();
    assert_eq!(first, "2026-01-02 03:04:05");
    assert_eq!(last, "2026-01-02 03:04:05");
    assert_eq!(span, 0.0);

    // Over-long lines are clipped to MAX_LINE characters without panicking.
    let long_line = format!("2026-01-02T03:04:05Z info {}", "x".repeat(20_000));
    let long = logfile::parse_text(&long_line, "long.log");
    assert_eq!(long.records.len(), 1);
    assert_eq!(long.records[0].raw.chars().count(), MAX_LINE);
    assert!(long.records[0].raw.starts_with("2026-01-02T03:04:05Z"));

    // Abnormal timestamps never panic and leave epoch unset when invalid.
    let weird = logfile::parse_text(
        "9999-99-99T99:99:99Z info weird\n2026-02-30T00:00:00Z info impossible\n",
        "weird.log",
    );
    assert_eq!(weird.records.len(), 2);
    assert!(weird.records.iter().all(|record| record.epoch.is_none()));
    assert_eq!(logfile::parse_time(""), (String::new(), None));
    assert_eq!(logfile::parse_time("not-a-time"), (String::new(), None));
    assert_eq!(
        logfile::parse_time("9999-99-99T99:99:99Z"),
        ("9999-99-99 99:99:99".to_string(), None)
    );
    assert_eq!(
        logfile::parse_time("2026-02-30T00:00:00Z"),
        ("2026-02-30 00:00:00".to_string(), None)
    );
    let (_, epoch) = logfile::parse_time("999999999999999999999999 x");
    assert!(epoch.is_none() || epoch.unwrap().is_finite());

    // Malformed IPs are ignored while valid neighbours are extracted.
    assert!(logfile::extract_ips("999.1.1.1 256.1.1.1 1.2.3.4.5").is_empty());
    assert!(logfile::extract_ips("1:2:3:4:5:6:7:8:9").is_empty());
    assert_eq!(
        logfile::extract_ips("from 10.0.0.1:80 via 10.0.0.2/24 to 10.0.0.3"),
        vec!["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    );
    assert!(logfile::extract_ips(&"9".repeat(5000)).is_empty());

    let dir = tempfile::tempdir().unwrap();
    let binary = dir.path().join("binary.log");
    fs::write(
        &binary,
        b"\xff\xfe bad bytes\n2026-01-02T03:04:05Z info ok\n",
    )
    .unwrap();
    assert_eq!(logfile::classify_input(&binary), Some("log"));
    let parsed = logfile::parse_path(&binary, MAX_RECORDS);
    assert_eq!(parsed.records.len(), 2);
    assert!(parsed.records[0].raw.contains('\u{fffd}'));
    assert_eq!(parsed.records[1].message, "info ok");
    assert_eq!(parsed.records[1].time, "2026-01-02 03:04:05");

    let bin_dat = dir.path().join("data.dat");
    fs::write(&bin_dat, [0u8, 1, 2, 3, 0xff]).unwrap();
    assert_eq!(logfile::classify_input(&bin_dat), None);
    let parsed = logfile::parse_path(&bin_dat, MAX_RECORDS);
    assert_eq!(parsed.records.len(), 1);

    let missing = dir.path().join("missing.log");
    let parsed = logfile::parse_path(&missing, MAX_RECORDS);
    assert!(parsed.records.is_empty());
    assert_eq!(parsed.format, "plain");

    // Limit 0 clamps to one record and marks the file truncated.
    let lines = dir.path().join("many.log");
    fs::write(
        &lines,
        "2026-01-02T03:04:05Z info a\n2026-01-02T03:04:06Z info b\n2026-01-02T03:04:07Z info c\n",
    )
    .unwrap();
    let shared = logfile::parse_path_shared(&lines, 0);
    assert_eq!(shared.records.len(), 1);
    assert!(shared.truncated);
}

#[test]
fn logfile_csv_jsonl_and_kv_boundaries() {
    // Wide CSV: fields are capped at MAX_CSV_FIELDS.
    let headers: Vec<String> = (1..=200).map(|index| format!("c{index}")).collect();
    let row: Vec<String> = (1..=200).map(|index| index.to_string()).collect();
    let csv = format!("{}\n{}\n", headers.join(","), row.join(","));
    let wide = logfile::parse_text(&csv, "wide.csv");
    assert_eq!(wide.format, "csv");
    assert_eq!(wide.fields().len(), MAX_CSV_FIELDS);
    assert_eq!(wide.records.len(), 1);
    assert_eq!(wide.records[0].fields.len(), MAX_CSV_FIELDS);
    assert_eq!(wide.records[0].fields.get("c128"), Some("128"));
    assert_eq!(wide.records[0].fields.get("c129"), None);

    // Duplicate and empty headers get deterministic names.
    let dup = logfile::parse_text("a,a,,\nx,1,y,z\n", "dup.csv");
    assert_eq!(dup.fields(), vec!["a", "a_2", "col_3", "col_4"]);
    assert_eq!(dup.records[0].fields.get("a"), Some("x"));
    assert_eq!(dup.records[0].fields.get("a_2"), Some("1"));
    assert_eq!(dup.records[0].fields.get("col_3"), Some("y"));
    assert_eq!(dup.records[0].fields.get("col_4"), Some("z"));

    // Unterminated quote does not hang or panic.
    let broken_quote = logfile::parse_text("a,b\n\"unterminated,1\n", "broken.csv");
    assert_eq!(broken_quote.records.len(), 1);

    // TSV delimiter is honoured.
    let tsv = logfile::parse_text(
        "time\tlevel\tmessage\n2026-01-02T03:04:05Z\twarn\thello\n",
        "events.tsv",
    );
    assert_eq!(tsv.format, "csv");
    assert_eq!(tsv.records[0].level, "warn");
    assert_eq!(tsv.records[0].message, "hello");

    // JSONL: malformed lines skipped, deep nesting bounded, long lines safe.
    let deep_json = r#"{"top":"v","a":{"b":{"c":{"d":{"e":{"f":{"g":{"h":{"i":1}}}}}}}}}"#;
    let long_value = "z".repeat(50_000);
    let jsonl = format!(
        "{deep_json}\n{{\"message\":\"{long_value}\"}}\nnot-json\n\n[]\n"
    );
    let parsed = logfile::parse_text(&jsonl, "events.jsonl");
    assert_eq!(parsed.format, "jsonl");
    assert_eq!(parsed.records.len(), 2);
    assert!(parsed.skipped >= 2);
    assert_eq!(parsed.records[0].fields.get("top"), Some("v"));
    assert!(parsed.records[0]
        .fields
        .keys()
        .iter()
        .all(|key| key.matches('.').count() <= 6));

    // kv_fields tolerates hostile separators and quotes.
    let (fields, message) = logfile::kv_fields("");
    assert!(fields.is_empty());
    assert_eq!(message, "");
    let (fields, _) = logfile::kv_fields("a=1 b=\"quoted value\" c='single' broken==x");
    assert_eq!(fields.get("a"), Some("1"));
    let _ = logfile::kv_fields("a=:b=c==d === ::: \"unterminated");
}

// ---------------------------------------------------------------------------
// Rule engine
// ---------------------------------------------------------------------------

#[test]
fn rules_empty_missing_oversized_and_invalid_utf8_files() {
    let dir = tempfile::tempdir().unwrap();

    let missing = dir.path().join("missing.txt");
    let error = load_rules(&missing).unwrap_err();
    assert!(error.contains("规则文件不存在"), "{error}");

    let empty = dir.path().join("empty.txt");
    fs::write(&empty, "").unwrap();
    assert_eq!(load_rules(&empty).unwrap_err(), "规则文件中没有可用的规则");

    let comments = dir.path().join("comments.txt");
    fs::write(&comments, "\n# only comments\n   \n").unwrap();
    assert_eq!(load_rules(&comments).unwrap_err(), "规则文件中没有可用的规则");

    let invalid_json = dir.path().join("broken.json");
    fs::write(&invalid_json, "{not json").unwrap();
    assert_eq!(load_rules(&invalid_json).unwrap_err(), "规则文件中没有可用的规则");

    let oversized = dir.path().join("huge.txt");
    let mut file = fs::File::create(&oversized).unwrap();
    file.write_all(&vec![b'a'; (MAX_RULE_FILE + 1) as usize]).unwrap();
    drop(file);
    let error = load_rules(&oversized).unwrap_err();
    assert!(error.contains("规则文件过大（上限 8 MiB）"), "{error}");

    // Invalid UTF-8 bytes are decoded lossily; valid lines still load.
    let lossy = dir.path().join("lossy.txt");
    fs::write(&lossy, b"ok = flag\n# \xff\xfe\n").unwrap();
    let rules = load_rules(&lossy).unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].name, "ok");
    assert!(rules[0].matches("flag{lossy}").0);

    // Invalid regex lines are skipped while valid lines survive.
    let mixed = parse_line_rules("ok = flag\\{.*\\}\nbad = (\nbad2 = [\n# comment\n\n");
    assert_eq!(mixed.len(), 1);
    assert_eq!(mixed[0].name, "ok");
    assert!(mixed[0].matches("flag{abc}").0);
    assert!(parse_line_rules("").is_empty());
    assert!(parse_line_rules("   \n\t\n").is_empty());
    assert!(parse_rules("", ".txt").is_empty());
}

#[test]
fn rules_yara_json_and_caps_are_bounded() {
    // Malformed YARA rules are ignored rather than crashing.
    assert!(parse_yara("").is_empty());
    assert!(parse_yara("rule broken {\n strings:\n $a = /abc/\n condition:\n $a\n").is_empty());
    assert!(parse_yara("rule empty { condition: true }").is_empty());
    assert!(parse_yara("rule badre { strings: $a = /(/ condition: $a }").is_empty());
    let mixed = parse_yara(
        concat!(
            "rule one {\n strings:\n  $a = /flag\\{[^}]+\\}/\n condition:\n  $a\n}\n",
            "rule two {\n strings:\n  $a = /abc/\n condition:\n  $s99\n}\n",
            "rule three {\n strings:\n  $a = /abc/\n condition:\n  2 of them\n}\n",
            "rule four {\n strings:\n  $a = /abc/\n condition:\n  any of them\n}\n",
            "rule trailing {\n"
        ),
    );
    let names: Vec<&str> = mixed.iter().map(|rule| rule.name.as_str()).collect();
    assert_eq!(names, vec!["one", "two", "three", "four"]);
    assert!(mixed[0].matches("flag{abc}").0);
    assert!(!mixed[1].matches("abc").0);
    assert!(!mixed[2].matches("abc").0);
    assert!(mixed[3].matches("abc").0);
    assert_eq!(mixed[2].mode, "count");
    assert_eq!(mixed[2].count, 2);

    // JSON edge cases: malformed, missing patterns, invalid regex, bad level.
    assert!(parse_json("{bad").is_empty());
    assert!(parse_json("[]").is_empty());
    assert!(parse_json("[1, 2, 3]").is_empty());
    assert!(parse_json("{\"rules\": {}}").is_empty());
    assert!(parse_json("[{\"name\":\"x\"}]").is_empty());
    assert!(parse_json("[{\"name\":\"x\",\"pattern\":\"(\"}]").is_empty());
    let parsed = parse_json(
        r#"[{"name":"  spaced  ","pattern":"hit","mode":"bogus","level":"bogus","tags":["t1",2]}]"#,
    );
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].name, "spaced");
    assert_eq!(parsed[0].mode, "any");
    let hits = match_text(&parsed, "a hit here", "1", "t", "data");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].level, "warn");
    assert!(match_text(&parsed, "", "1", "t", "data").is_empty());

    // Rule count caps for all three formats.
    let many_lines: String = (0..(MAX_RULES + 50))
        .map(|index| format!("r{index} = pat{index}\n"))
        .collect();
    assert_eq!(parse_line_rules(&many_lines).len(), MAX_RULES);

    let many_yara: String = (0..(MAX_RULES + 50))
        .map(|index| {
            format!(
                "rule y{index} {{\n strings:\n  $a = /pat{index}/\n condition:\n  $a\n}}\n"
            )
        })
        .collect();
    assert_eq!(parse_yara(&many_yara).len(), MAX_RULES);

    let items: Vec<String> = (0..(MAX_RULES + 50))
        .map(|index| format!("{{\"name\":\"j{index}\",\"pattern\":\"pat{index}\"}}"))
        .collect();
    let many_json = format!("[{}]", items.join(","));
    assert_eq!(parse_json(&many_json).len(), MAX_RULES);

    // Match cap: one hit per rule, limited to MAX_MATCHES.
    let matching: String = (0..(MAX_RULES + 5))
        .map(|index| format!("m{index} = hit\n"))
        .collect();
    let rules = parse_line_rules(&matching);
    assert_eq!(rules.len(), MAX_RULES);
    let hits = match_text(&rules, "hit", "1", "t", "data");
    assert_eq!(hits.len(), MAX_MATCHES);

    // scan_rows tolerates malformed hex and short rows.
    let rule = parse_line_rules("needle = needle\n");
    let rows = vec![
        vec!["1".to_string(), "0.1".to_string(), "TCP".to_string()],
        vec![
            "2".to_string(),
            "0.2".to_string(),
            "TCP".to_string(),
            "zz".to_string(),
            "6e6565646c65".to_string(),
            "".to_string(),
            "".to_string(),
            "".to_string(),
            "".to_string(),
        ],
        vec!["3".to_string(), "0.3".to_string(), "DNS".to_string(), "0".to_string()],
    ];
    let found = scan_rows(&rule, &rows, None, 10);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].frame, "2");
    assert!(scan_rows(&rule, &[], None, 10).is_empty());
    assert!(scan_rows(&[], &rows, None, 10).is_empty());
    assert_eq!(rules::decode_payload("zz"), "");
    assert_eq!(rules::decode_payload("4"), "");
}

// ---------------------------------------------------------------------------
// Codec helpers
// ---------------------------------------------------------------------------

#[test]
fn codec_helpers_handle_empty_and_invalid_inputs() {
    assert_eq!(codec::url_unquote(""), "");
    let _ = codec::url_unquote("%ZZ%2%");
    assert!(codec::tolerant_base64_decode("@@@")
        .map(|bytes| bytes.is_empty())
        .unwrap_or(true));
    assert!(codec::b64decode_text("").is_empty());
    assert_eq!(codec::b32decode_text("!!!!"), "!!!!====");
    assert_eq!(codec::hexdecode_text("0xzz"), "zz");
    assert!(codec::decode_chain("", 3).is_empty());
    assert!(!codec::decode_chain("!!!!", 10).is_empty());
    assert_eq!(codec::shannon_entropy(&[]), 0.0);
    assert_eq!(codec::shannon_entropy(b"aaaa"), 0.0);
    assert!(codec::best_effort(&[]).is_empty());
    assert_eq!(codec::best_effort(&[0xff, 0xfe]), "\u{00ff}\u{00fe}");

    // Large inputs stay bounded and terminate quickly.
    let big = "A".repeat(100_000);
    let decoded = codec::b64decode_text(&big);
    assert!(decoded.len() <= big.len());
    let long_hex = "41".repeat(50_000);
    assert_eq!(codec::hexdecode_text(&long_hex).len(), 50_000);
}
