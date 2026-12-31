//! TCP stream reassembly for the raw protocol parsers.
//!
//! Port of ``fnet/utils/stream.py``: rows are ordered by TCP sequence number
//! (not capture order), retransmissions/overlaps are kept once, gaps are
//! counted, and every byte keeps the frame number that carried it.  The
//! frame lookup uses a binary search over the segment spans so it stays
//! O(log n) even for streams with thousands of segments.

use std::collections::HashMap;

use fnet_core::context::FeatureContext;
use fnet_core::pcap::hex_to_bytes;

use crate::common::tshark_rows;

pub const MAX_STREAM_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_TOTAL_BYTES: usize = 32 * 1024 * 1024;
const SEQ_MOD: i64 = 0x1_0000_0000;
const SEQ_HALF: i64 = 0x8000_0000;

pub const STREAM_FIELDS: &[&str] = &[
    "frame.number",
    "tcp.stream",
    "ip.src",
    "tcp.srcport",
    "ip.dst",
    "tcp.dstport",
    "tcp.seq",
    "tcp.payload",
];

#[derive(Debug, Clone, Default)]
pub struct StreamData {
    pub stream: String,
    pub src: String,
    pub sport: String,
    pub dst: String,
    pub dport: String,
    pub data: Vec<u8>,
    /// ``(start, end, frame)`` spans into [`Self::data`].
    pub segments: Vec<(usize, usize, String)>,
    pub gaps: usize,
    pub retransmits: usize,
    pub truncated: bool,
}

impl StreamData {
    /// Return the frame that carried ``offset`` (best effort).
    pub fn frame_at(&self, offset: i64) -> String {
        if self.segments.is_empty() {
            return String::new();
        }
        let position = offset.max(0) as usize;
        let idx = self
            .segments
            .partition_point(|item| item.0 <= position)
            .saturating_sub(1);
        let (_, end, frame) = &self.segments[idx];
        if position >= *end && idx + 1 < self.segments.len() {
            return self.segments[idx + 1].2.clone();
        }
        if frame.is_empty() {
            self.segments[idx].2.clone()
        } else {
            frame.clone()
        }
    }

    pub fn spans(&self) -> impl Iterator<Item = &(usize, usize, String)> {
        self.segments.iter()
    }

    pub fn direction(&self) -> String {
        format!(
            "{}:{} -> {}:{}",
            self.src, self.sport, self.dst, self.dport
        )
    }
}

#[derive(Debug, Clone)]
struct Segment<'a> {
    frame: &'a str,
    seq: Option<i64>,
    order: usize,
    data: Vec<u8>,
}

fn parse_seq(value: &str) -> Option<i64> {
    let text = value.trim();
    if text.is_empty() {
        return None;
    }
    text.parse::<i64>().ok().map(|n| n.rem_euclid(SEQ_MOD))
}

fn assemble(segments: &[Segment<'_>], limit: usize) -> (Vec<u8>, Vec<(usize, usize, String)>, usize, usize, bool) {
    if segments.is_empty() {
        return (Vec::new(), Vec::new(), 0, 0, false);
    }
    if segments.iter().any(|segment| segment.seq.is_none()) {
        let mut ordered: Vec<&Segment> = segments.iter().collect();
        ordered.sort_by_key(|item| item.order);
        let mut buffer: Vec<u8> = Vec::new();
        let mut spans: Vec<(usize, usize, String)> = Vec::new();
        let mut truncated = false;
        for segment in ordered {
            if buffer.len() >= limit {
                truncated = true;
                break;
            }
            let room = limit - buffer.len();
            let payload = &segment.data[..segment.data.len().min(room)];
            let start = buffer.len();
            buffer.extend_from_slice(payload);
            spans.push((start, buffer.len(), segment.frame.to_string()));
        }
        return (buffer, spans, 0, 0, truncated);
    }

    let base = segments[0].seq.unwrap_or(0);
    let mut rel: Vec<(i64, &Segment)> = Vec::with_capacity(segments.len());
    for segment in segments {
        let seq = segment.seq.unwrap_or(0);
        let mut delta = (seq - base).rem_euclid(SEQ_MOD);
        if delta >= SEQ_HALF {
            delta -= SEQ_MOD;
        }
        rel.push((delta, segment));
    }
    rel.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.order.cmp(&b.1.order)));
    let origin = rel[0].0;

    let mut buffer: Vec<u8> = Vec::new();
    let mut spans: Vec<(usize, usize, String)> = Vec::new();
    let mut gaps = 0usize;
    let mut retransmits = 0usize;
    let mut truncated = false;
    let mut expected = origin;
    for (offset, segment) in rel {
        let seg_len = segment.data.len() as i64;
        if offset + seg_len <= expected {
            retransmits += 1;
            continue;
        }
        if offset > expected {
            gaps += 1;
        }
        let skip = (expected - offset).max(0) as usize;
        let mut payload: &[u8] = &segment.data[skip.min(segment.data.len())..];
        if buffer.len() + payload.len() > limit {
            let room = limit.saturating_sub(buffer.len());
            payload = &payload[..payload.len().min(room)];
            truncated = true;
        }
        if payload.is_empty() {
            expected = expected.max(offset + seg_len);
            continue;
        }
        let start = buffer.len();
        buffer.extend_from_slice(payload);
        spans.push((start, buffer.len(), segment.frame.to_string()));
        expected = offset + seg_len;
        if truncated {
            break;
        }
    }
    (buffer, spans, gaps, retransmits, truncated)
}

/// Reassemble tshark field rows into per-direction byte streams.
///
/// Each row must contain, in order: ``frame.number, tcp.stream, ip.src,
/// tcp.srcport, ip.dst, tcp.dstport, tcp.seq, tcp.payload``.
pub fn reassemble_rows(rows: &[Vec<String>]) -> Vec<StreamData> {
    reassemble_rows_limited(rows, MAX_STREAM_BYTES, MAX_TOTAL_BYTES)
}

pub fn reassemble_rows_limited(
    rows: &[Vec<String>],
    max_stream_bytes: usize,
    max_total_bytes: usize,
) -> Vec<StreamData> {
    let mut groups: Vec<((String, String, String, String, String), Vec<Segment<'_>>)> =
        Vec::new();
    let mut index_by_key: HashMap<(&str, &str, &str, &str, &str), usize> = HashMap::new();
    let mut order = 0usize;
    for row in rows {
        let field = |index: usize| row.get(index).map(String::as_str).unwrap_or("");
        let stream = field(1);
        if stream.is_empty() {
            continue;
        }
        let data = hex_to_bytes(field(7));
        if data.is_empty() {
            continue;
        }
        let frame = field(0);
        let src = field(2);
        let sport = field(3);
        let dst = field(4);
        let dport = field(5);
        let seq = field(6);
        let key = (stream, src, sport, dst, dport);
        let idx = match index_by_key.get(&key) {
            Some(idx) => *idx,
            None => {
                let idx = groups.len();
                index_by_key.insert(key, idx);
                groups.push((
                    (
                        stream.to_string(),
                        src.to_string(),
                        sport.to_string(),
                        dst.to_string(),
                        dport.to_string(),
                    ),
                    Vec::new(),
                ));
                idx
            }
        };
        groups[idx].1.push(Segment {
            frame,
            seq: parse_seq(seq),
            order,
            data,
        });
        order += 1;
    }

    let mut streams: Vec<StreamData> = Vec::new();
    let mut remaining = max_total_bytes;
    for (key, segments) in groups {
        if remaining == 0 {
            break;
        }
        let (stream, src, sport, dst, dport) = key;
        let limit = max_stream_bytes.min(remaining);
        let (data, spans, gaps, retransmits, truncated) = assemble(&segments, limit);
        remaining -= data.len();
        streams.push(StreamData {
            stream,
            src,
            sport,
            dst,
            dport,
            data,
            segments: spans,
            gaps,
            retransmits,
            truncated,
        });
    }
    streams.sort_by(|a, b| {
        let sa = a.stream.parse::<u64>().unwrap_or(1_000_000_000);
        let sb = b.stream.parse::<u64>().unwrap_or(1_000_000_000);
        sa.cmp(&sb).then_with(|| a.sport.cmp(&b.sport))
    });
    streams
}

/// Fetch and reassemble TCP payload rows for a display filter.
pub fn stream_rows(
    ctx: &FeatureContext,
    display_filter: &str,
    limit: usize,
    extra: Option<&[String]>,
) -> Vec<StreamData> {
    let fields: Vec<String> = STREAM_FIELDS.iter().map(|s| s.to_string()).collect();
    let rows = tshark_rows(ctx, &fields, display_filter, limit, extra);
    reassemble_rows(&rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(frame: &str, stream: &str, src: &str, sport: &str, dst: &str, dport: &str, seq: &str, payload: &[u8]) -> Vec<String> {
        vec![
            frame.to_string(),
            stream.to_string(),
            src.to_string(),
            sport.to_string(),
            dst.to_string(),
            dport.to_string(),
            seq.to_string(),
            hex::encode(payload),
        ]
    }

    #[test]
    fn out_of_order_retransmit_and_gap() {
        let rows = vec![
            row("3", "0", "10.0.0.1", "1234", "10.0.0.2", "80", "1006", b"bb"),
            row("1", "0", "10.0.0.1", "1234", "10.0.0.2", "80", "1000", b"aaaa"),
            row("2", "0", "10.0.0.1", "1234", "10.0.0.2", "80", "1004", b"cc"),
            row("4", "0", "10.0.0.1", "1234", "10.0.0.2", "80", "1006", b"bb"),
        ];
        let streams = reassemble_rows(&rows);
        assert_eq!(streams.len(), 1);
        let item = &streams[0];
        assert_eq!(item.data, b"aaaaccbb");
        assert_eq!(item.retransmits, 1);
        assert_eq!(item.gaps, 0);
        assert_eq!(item.frame_at(0), "1");
        assert_eq!(item.frame_at(6), "3");
        assert_eq!(item.direction(), "10.0.0.1:1234 -> 10.0.0.2:80");
    }

    #[test]
    fn missing_sequence_falls_back_to_capture_order() {
        let rows = vec![
            row("1", "0", "a", "1", "b", "2", "", b"one"),
            row("2", "0", "a", "1", "b", "2", "", b"two"),
        ];
        let streams = reassemble_rows(&rows);
        assert_eq!(streams[0].data, b"onetwo");
        let frames: Vec<&str> = streams[0].spans().map(|s| s.2.as_str()).collect();
        assert_eq!(frames, vec!["1", "2"]);
    }

    #[test]
    fn directions_are_separate_and_gap_is_counted() {
        let rows = vec![
            row("1", "0", "a", "1", "b", "2", "0", b"hi"),
            row("2", "0", "b", "2", "a", "1", "0", b"yo"),
            row("3", "1", "a", "1", "b", "2", "1000", b"aa"),
            row("4", "1", "a", "1", "b", "2", "1006", b"bb"),
        ];
        let items = reassemble_rows(&rows);
        assert_eq!(items.len(), 3);
        let gap = items.iter().find(|s| s.stream == "1").unwrap();
        assert_eq!(gap.gaps, 1);
        assert_eq!(gap.data, b"aabb");
        assert_eq!(gap.frame_at(0), "3");
        assert_eq!(gap.frame_at(2), "4");
    }

    #[test]
    fn sequence_wraparound_is_ordered() {
        let rows = vec![
            row("1", "0", "a", "1", "b", "2", "4294967295", b"A"),
            row("2", "0", "a", "1", "b", "2", "0", b"B"),
        ];
        let item = &reassemble_rows(&rows)[0];
        assert_eq!(item.data, b"AB");
        assert_eq!(item.gaps, 0);
    }

    #[test]
    fn truncation_respects_limits() {
        let rows = vec![
            row("1", "0", "a", "1", "b", "2", "1", b"abcd"),
            row("2", "0", "a", "1", "b", "2", "5", b"efgh"),
        ];
        let items = reassemble_rows_limited(&rows, 6, 100);
        assert_eq!(items[0].data, b"abcdef");
        assert!(items[0].truncated);
        let items = reassemble_rows_limited(&rows, 100, 3);
        assert_eq!(items[0].data, b"abc");
    }
}
