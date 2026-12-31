//! SSH version exchange, KEXINIT and userauth parsing and analysis.
//!
//! Port of ``fnet/utils/ssh.py`` and ``fnet/features/ssh.py``.

use std::collections::HashSet;

use fnet_core::context::FeatureContext;

use crate::common::clean_cell;
use crate::streams::protocol_streams;

pub const MAX_MESSAGES: usize = 20_000;
pub const MAX_PACKET: usize = 4 * 1024 * 1024;
pub const DEFAULT_BRUTE_THRESHOLD: i64 = 5;

pub fn msg_name(msg_type: i32) -> Option<&'static str> {
    match msg_type {
        1 => Some("DISCONNECT"),
        2 => Some("IGNORE"),
        3 => Some("UNIMPLEMENTED"),
        4 => Some("DEBUG"),
        5 => Some("SERVICE_REQUEST"),
        6 => Some("SERVICE_ACCEPT"),
        20 => Some("KEXINIT"),
        21 => Some("NEWKEYS"),
        50 => Some("USERAUTH_REQUEST"),
        51 => Some("USERAUTH_FAILURE"),
        52 => Some("USERAUTH_SUCCESS"),
        53 => Some("USERAUTH_BANNER"),
        80 => Some("GLOBAL_REQUEST"),
        81 => Some("REQUEST_SUCCESS"),
        82 => Some("REQUEST_FAILURE"),
        90 => Some("CHANNEL_OPEN"),
        94 => Some("CHANNEL_DATA"),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshError(pub String);

fn err<T>(message: &str) -> Result<T, SshError> {
    Err(SshError(message.to_string()))
}

fn read_string(data: &[u8], offset: usize) -> Result<(Vec<u8>, usize), SshError> {
    if offset + 4 > data.len() {
        return err("truncated string header");
    }
    let length = u32::from_be_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ]) as usize;
    if length > MAX_PACKET || offset + 4 + length > data.len() {
        return err("truncated string value");
    }
    Ok((
        data[offset + 4..offset + 4 + length].to_vec(),
        offset + 4 + length,
    ))
}

fn read_name_list(data: &[u8], offset: usize) -> Result<(Vec<String>, usize), SshError> {
    let (raw, next) = read_string(data, offset)?;
    let text = String::from_utf8_lossy(&raw).to_string();
    let names = text
        .split(',')
        .filter(|name| !name.is_empty())
        .map(str::to_string)
        .collect();
    Ok((names, next))
}

#[derive(Debug, Clone, Default)]
pub struct BannerFields {
    pub banner: String,
    pub protocol: String,
    pub software: String,
    pub comment: String,
}

pub fn parse_banner(data: &[u8], offset: usize) -> Option<(BannerFields, usize)> {
    if offset > data.len() {
        return None;
    }
    let rel = data[offset..]
        .windows(4)
        .position(|window| window == b"SSH-")?;
    let index = offset + rel;
    let end_rel = data[index..].iter().position(|&byte| byte == b'\n')?;
    let end = index + end_rel;
    let mut line_bytes = &data[index..end];
    while line_bytes.ends_with(b"\r") {
        line_bytes = &line_bytes[..line_bytes.len() - 1];
    }
    let line = String::from_utf8_lossy(line_bytes).to_string();
    let body = &line[4..];
    let (head, comment) = match body.split_once(' ') {
        Some((head, comment)) => (head, comment),
        None => (body, ""),
    };
    let (proto, software) = match head.split_once('-') {
        Some((proto, software)) => (proto, software),
        None => (head, ""),
    };
    let protocol = if proto.is_empty() { head } else { proto }.to_string();
    let software = software.to_string();
    let comment = comment.to_string();
    Some((
        BannerFields {
            banner: line,
            protocol,
            software,
            comment,
        },
        end + 1,
    ))
}

#[derive(Debug, Clone, Default)]
pub struct SshFields {
    pub banner: Option<String>,
    pub protocol: Option<String>,
    pub software: Option<String>,
    pub comment: Option<String>,
    pub kex_algorithms: Vec<String>,
    pub server_host_key_algorithms: Vec<String>,
    pub encryption_algorithms_client_to_server: Vec<String>,
    pub encryption_algorithms_server_to_client: Vec<String>,
    pub mac_algorithms_client_to_server: Vec<String>,
    pub mac_algorithms_server_to_client: Vec<String>,
    pub compression_algorithms_client_to_server: Vec<String>,
    pub compression_algorithms_server_to_client: Vec<String>,
    pub languages_client_to_server: Vec<String>,
    pub languages_server_to_client: Vec<String>,
    pub first_kex_packet_follows: Option<bool>,
    pub user: Option<String>,
    pub service: Option<String>,
    pub method: Option<String>,
    pub password: Option<String>,
    pub has_signature: Option<bool>,
    pub algorithm: Option<String>,
    pub key_blob: Option<String>,
    pub methods: Vec<String>,
    pub partial_success: Option<bool>,
    pub remaining: Option<usize>,
    pub truncated: bool,
}

pub fn parse_kexinit(payload: &[u8]) -> SshFields {
    let mut fields = SshFields::default();
    let mut offset = 16usize;
    let keys = [
        "kex_algorithms",
        "server_host_key_algorithms",
        "encryption_algorithms_client_to_server",
        "encryption_algorithms_server_to_client",
        "mac_algorithms_client_to_server",
        "mac_algorithms_server_to_client",
        "compression_algorithms_client_to_server",
        "compression_algorithms_server_to_client",
        "languages_client_to_server",
        "languages_server_to_client",
    ];
    for key in keys {
        let Ok((names, next)) = read_name_list(payload, offset) else {
            return fields;
        };
        offset = next;
        match key {
            "kex_algorithms" => fields.kex_algorithms = names,
            "server_host_key_algorithms" => fields.server_host_key_algorithms = names,
            "encryption_algorithms_client_to_server" => {
                fields.encryption_algorithms_client_to_server = names
            }
            "encryption_algorithms_server_to_client" => {
                fields.encryption_algorithms_server_to_client = names
            }
            "mac_algorithms_client_to_server" => fields.mac_algorithms_client_to_server = names,
            "mac_algorithms_server_to_client" => fields.mac_algorithms_server_to_client = names,
            "compression_algorithms_client_to_server" => {
                fields.compression_algorithms_client_to_server = names
            }
            "compression_algorithms_server_to_client" => {
                fields.compression_algorithms_server_to_client = names
            }
            "languages_client_to_server" => fields.languages_client_to_server = names,
            _ => fields.languages_server_to_client = names,
        }
    }
    if offset < payload.len() {
        fields.first_kex_packet_follows = Some(payload[offset] != 0);
    }
    fields
}

pub fn parse_userauth_request(payload: &[u8]) -> SshFields {
    let mut fields = SshFields::default();
    let parsed = (|| -> Result<(), SshError> {
        let (user_raw, mut offset) = read_string(payload, 0)?;
        let (service_raw, next) = read_string(payload, offset)?;
        offset = next;
        let (method_raw, next) = read_string(payload, offset)?;
        offset = next;
        let user = String::from_utf8_lossy(&user_raw).to_string();
        let service = String::from_utf8_lossy(&service_raw).to_string();
        let method = String::from_utf8_lossy(&method_raw).to_string();
        fields.user = Some(user);
        fields.service = Some(service);
        fields.method = Some(method.clone());
        if method == "password" {
            if offset < payload.len() {
                offset += 1;
            }
            let (password, _next) = read_string(payload, offset)?;
            fields.password = Some(String::from_utf8_lossy(&password).to_string());
        } else if method == "publickey" {
            if offset < payload.len() {
                fields.has_signature = Some(payload[offset] != 0);
                offset += 1;
            }
            let (algo, next) = read_string(payload, offset)?;
            offset = next;
            fields.algorithm = Some(String::from_utf8_lossy(&algo).to_string());
            let (blob, _next) = read_string(payload, offset)?;
            fields.key_blob = Some(hex::encode(blob));
        } else if method == "hostbased" {
            let (algo, _next) = read_string(payload, offset)?;
            fields.algorithm = Some(String::from_utf8_lossy(&algo).to_string());
        }
        Ok(())
    })();
    if parsed.is_err() {
        fields.truncated = true;
    }
    fields
}

#[derive(Debug, Clone)]
pub struct SshMessage {
    pub kind: String,
    pub name: String,
    pub msg_type: i32,
    pub offset: usize,
    pub frame: String,
    pub fields: SshFields,
    pub raw: Vec<u8>,
    pub encrypted: bool,
}

impl SshMessage {
    pub fn type_name(&self) -> String {
        if !self.name.is_empty() {
            return self.name.clone();
        }
        if let Some(name) = msg_name(self.msg_type) {
            return name.to_string();
        }
        format!("MSG_{}", self.msg_type)
    }
}

pub fn parse_stream<F: Fn(usize) -> String>(
    data: &[u8],
    frame_lookup: Option<&F>,
) -> Vec<SshMessage> {
    let mut messages = Vec::new();
    let size = data.len();
    let mut offset = 0usize;
    while let Some((banner, end)) = parse_banner(data, offset) {
        let mut fields = SshFields::default();
        fields.banner = Some(banner.banner);
        fields.protocol = Some(banner.protocol);
        fields.software = Some(banner.software);
        fields.comment = Some(banner.comment);
        let frame = frame_lookup.map(|lookup| lookup(offset)).unwrap_or_default();
        messages.push(SshMessage {
            kind: "banner".into(),
            name: "VERSION".into(),
            msg_type: -1,
            offset,
            frame,
            fields,
            raw: data[offset..end].to_vec(),
            encrypted: false,
        });
        offset = end;
    }
    let mut encrypted = false;
    while offset + 5 <= size && messages.len() < MAX_MESSAGES {
        let packet_len = u32::from_be_bytes([
            data[offset],
            data[offset + 1],
            data[offset + 2],
            data[offset + 3],
        ]) as usize;
        if packet_len < 4 || packet_len > MAX_PACKET || offset + 4 + packet_len > size {
            encrypted = true;
            break;
        }
        let padding_len = data[offset + 4] as i64;
        let payload_len = packet_len as i64 - 1 - padding_len;
        if payload_len < 0 || offset + 4 + packet_len > size {
            encrypted = true;
            break;
        }
        let payload = &data[offset + 5..offset + 5 + payload_len as usize];
        let msg_type = payload.first().map(|&byte| byte as i32).unwrap_or(-1);
        let frame = frame_lookup.map(|lookup| lookup(offset)).unwrap_or_default();
        let raw_end = offset + 4 + packet_len;
        let (name, fields) = match msg_type {
            20 => {
                let fields = parse_kexinit(&payload[1..]);
                ("KEXINIT".to_string(), fields)
            }
            50 => {
                let fields = parse_userauth_request(&payload[1..]);
                ("USERAUTH_REQUEST".to_string(), fields)
            }
            51 => {
                let body = &payload[1..];
                let mut fields = SshFields::default();
                match read_name_list(body, 0) {
                    Ok((names, pos)) => {
                        fields.methods = names;
                        if pos < body.len() {
                            fields.partial_success = Some(body[pos] != 0);
                        }
                    }
                    Err(_) => fields.truncated = true,
                }
                ("USERAUTH_FAILURE".to_string(), fields)
            }
            53 => {
                let mut fields = SshFields::default();
                match read_string(&payload[1..], 0) {
                    Ok((text, _)) => {
                        fields.banner = Some(String::from_utf8_lossy(&text).to_string())
                    }
                    Err(_) => fields.truncated = true,
                }
                ("USERAUTH_BANNER".to_string(), fields)
            }
            other => (
                msg_name(other).unwrap_or("").to_string(),
                SshFields::default(),
            ),
        };
        messages.push(SshMessage {
            kind: "packet".into(),
            name,
            msg_type,
            offset,
            frame,
            fields,
            raw: data[offset..raw_end].to_vec(),
            encrypted: false,
        });
        if msg_type == 21 {
            encrypted = true;
        }
        offset += 4 + packet_len;
    }
    if encrypted && offset < size {
        let mut fields = SshFields::default();
        fields.remaining = Some(size - offset);
        let frame = frame_lookup.map(|lookup| lookup(offset)).unwrap_or_default();
        messages.push(SshMessage {
            kind: "encrypted".into(),
            name: "ENCRYPTED".into(),
            msg_type: -1,
            offset,
            frame,
            fields,
            raw: data[offset..].to_vec(),
            encrypted: true,
        });
    }
    messages
}

pub fn looks_like_ssh(data: &[u8]) -> bool {
    let head = &data[..data.len().min(256)];
    if head.is_empty() {
        return false;
    }
    if head.starts_with(b"SSH-") {
        return parse_banner(head, 0).is_some();
    }
    false
}

#[derive(Debug, Clone, Default)]
pub struct AuthEvent {
    pub kind: String,
    pub frame: String,
    pub user: String,
    pub method: String,
    pub password: String,
    pub algorithm: String,
    pub methods: Vec<String>,
    pub partial: bool,
}

pub fn auth_events(messages: &[SshMessage]) -> Vec<AuthEvent> {
    let mut events = Vec::new();
    let mut last_user = String::new();
    for message in messages {
        if message.kind != "packet" {
            continue;
        }
        if message.msg_type == 50 {
            last_user = message.fields.user.clone().unwrap_or_default();
            events.push(AuthEvent {
                kind: "request".into(),
                frame: message.frame.clone(),
                user: last_user.clone(),
                method: message.fields.method.clone().unwrap_or_default(),
                password: message.fields.password.clone().unwrap_or_default(),
                algorithm: message.fields.algorithm.clone().unwrap_or_default(),
                methods: Vec::new(),
                partial: false,
            });
        } else if message.msg_type == 51 {
            events.push(AuthEvent {
                kind: "failure".into(),
                frame: message.frame.clone(),
                user: last_user.clone(),
                method: String::new(),
                password: String::new(),
                algorithm: String::new(),
                methods: message.fields.methods.clone(),
                partial: message.fields.partial_success.unwrap_or(false),
            });
        } else if message.msg_type == 52 {
            events.push(AuthEvent {
                kind: "success".into(),
                frame: message.frame.clone(),
                user: last_user.clone(),
                method: String::new(),
                password: String::new(),
                algorithm: String::new(),
                methods: Vec::new(),
                partial: false,
            });
        }
    }
    events
}

pub fn failure_counts(events: &[AuthEvent]) -> Vec<(String, usize)> {
    let mut counts: Vec<(String, usize)> = Vec::new();
    for event in events {
        if event.kind != "failure" {
            continue;
        }
        let user = event.user.clone();
        if let Some(entry) = counts.iter_mut().find(|(key, _)| *key == user) {
            entry.1 += 1;
        } else {
            counts.push((user, 1));
        }
    }
    counts
}

fn count_for(counts: &[(String, usize)], user: &str) -> usize {
    counts
        .iter()
        .find(|(key, _)| key == user)
        .map(|(_, count)| *count)
        .unwrap_or(0)
}

fn threshold_from_ctx(ctx: &FeatureContext) -> i64 {
    let raw = match ctx.param("ssh_brute_threshold") {
        None => String::new(),
        Some(serde_json::Value::Null) => String::new(),
        Some(serde_json::Value::Bool(false)) => String::new(),
        Some(serde_json::Value::Bool(true)) => "True".to_string(),
        Some(serde_json::Value::Number(number)) => {
            if number.as_f64() == Some(0.0) {
                String::new()
            } else {
                number.to_string()
            }
        }
        Some(serde_json::Value::String(text)) => text.clone(),
        Some(serde_json::Value::Array(items)) => {
            if items.is_empty() {
                String::new()
            } else {
                format!("{items:?}")
            }
        }
        Some(serde_json::Value::Object(map)) => {
            if map.is_empty() {
                String::new()
            } else {
                format!("{map:?}")
            }
        }
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return DEFAULT_BRUTE_THRESHOLD;
    }
    trimmed.parse::<i64>().unwrap_or(DEFAULT_BRUTE_THRESHOLD)
}

pub fn analyze(ctx: &mut FeatureContext) {
    let matcher = looks_like_ssh;
    let streams = protocol_streams(ctx, "", Some(&matcher as &dyn Fn(&[u8]) -> bool), 60_000);
    if streams.is_empty() {
        ctx.report("没有发现 SSH 流量", "warn");
        return;
    }

    let threshold = threshold_from_ctx(ctx);
    let mut timeline: Vec<String> = Vec::new();
    let mut passwords: Vec<String> = Vec::new();
    let mut reported_brute: HashSet<String> = HashSet::new();

    let mut groups: Vec<(String, Vec<&crate::streams::StreamData>)> = Vec::new();
    for stream in &streams {
        if let Some((_, group)) = groups.iter_mut().find(|(sid, _)| *sid == stream.stream) {
            group.push(stream);
        } else {
            groups.push((stream.stream.clone(), vec![stream]));
        }
    }

    for (index, (_sid, group)) in groups.iter().enumerate() {
        if ctx.check_cancel().is_err() {
            return;
        }
        ctx.set_progress((index as f64 / groups.len() as f64 * 90.0) as i32);
        let mut usernames: Vec<String> = Vec::new();
        let mut parsed: Vec<(&crate::streams::StreamData, Vec<SshMessage>, Vec<AuthEvent>)> =
            Vec::new();
        for stream in group {
            if stream.gaps > 0 {
                ctx.report(
                    &format!(
                        "SSH 流 {} 存在 {} 处序列空洞",
                        stream.stream, stream.gaps
                    ),
                    "warn",
                );
            }
            let lookup = |offset: usize| stream.frame_at(offset);
            let messages = parse_stream(&stream.data, Some(&lookup));
            let events = auth_events(&messages);
            for event in &events {
                if event.kind == "request" && !event.user.is_empty() {
                    usernames.push(event.user.clone());
                }
            }
            parsed.push((*stream, messages, events));
        }
        let unique: HashSet<&String> = usernames.iter().collect();
        let borrowed = if unique.len() == 1 {
            usernames[0].clone()
        } else {
            String::new()
        };
        for (stream, messages, mut events) in parsed {
            let direction = stream.direction();
            for event in events.iter_mut() {
                if (event.kind == "failure" || event.kind == "success") && event.user.is_empty() {
                    event.user = borrowed.clone();
                }
            }
            let failures = failure_counts(&events);

            for message in &messages {
                if ctx.check_cancel().is_err() {
                    return;
                }
                let frame = message.frame.clone();
                if message.kind == "banner" {
                    let software = message.fields.software.clone().unwrap_or_default();
                    let protocol = message.fields.protocol.clone().unwrap_or_default();
                    ctx.report(
                        &format!(
                            "帧 {frame} SSH 版本交换 [{direction}] {software} ({protocol})"
                        ),
                        "info",
                    );
                    let summary = format!("SSH 版本 {protocol} {software}")
                        .trim()
                        .to_string();
                    let mut extra = std::collections::BTreeMap::new();
                    extra.insert("protocol".into(), "ssh".into());
                    extra.insert("software".into(), software);
                    ctx.add_finding(
                        "protocol",
                        &summary,
                        &frame,
                        message.fields.banner.as_deref().unwrap_or(""),
                        "info",
                        Some(extra),
                    );
                } else if message.type_name() == "KEXINIT" {
                    let fields = &message.fields;
                    let kex = fields
                        .kex_algorithms
                        .iter()
                        .take(6)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(",");
                    let host_key = fields
                        .server_host_key_algorithms
                        .iter()
                        .take(6)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(",");
                    let cipher = fields
                        .encryption_algorithms_client_to_server
                        .iter()
                        .take(6)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(",");
                    let mac = fields
                        .mac_algorithms_client_to_server
                        .iter()
                        .take(6)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(",");
                    let compression = fields
                        .compression_algorithms_client_to_server
                        .iter()
                        .take(6)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(",");
                    ctx.report(
                        &format!("帧 {frame} SSH 算法协商 [{direction}]:"),
                        "info",
                    );
                    for (label, value) in [
                        ("KEX", kex),
                        ("主机密钥", host_key),
                        ("加密", cipher),
                        ("MAC", mac),
                        ("压缩", compression),
                    ] {
                        if !value.is_empty() {
                            ctx.report(
                                &format!("  {label}: {}", clean_cell(&value, 200)),
                                "debug",
                            );
                        }
                    }
                } else if message.kind == "encrypted" {
                    let remaining = message.fields.remaining.unwrap_or(0);
                    ctx.report(
                        &format!(
                            "帧 {frame} SSH 会话从此帧开始加密 (剩余 {remaining} 字节无法解析)"
                        ),
                        "info",
                    );
                }
            }

            for event in &events {
                if ctx.check_cancel().is_err() {
                    return;
                }
                let frame = event.frame.clone();
                let user = if event.user.is_empty() {
                    "-".to_string()
                } else {
                    event.user.clone()
                };
                let frame_dash = if frame.is_empty() {
                    "-".to_string()
                } else {
                    frame.clone()
                };
                if event.kind == "request" {
                    let method = event.method.clone();
                    if method == "password" && !event.password.is_empty() {
                        let password = event.password.clone();
                        if !passwords.contains(&password) {
                            passwords.push(password.clone());
                        }
                        ctx.report(
                            &format!(
                                "帧 {frame} SSH 口令认证 [{direction}] 用户={user} 密码={password}"
                            ),
                            "good",
                        );
                        let mut extra = std::collections::BTreeMap::new();
                        extra.insert("protocol".into(), "ssh".into());
                        extra.insert("account".into(), user.clone());
                        extra.insert("password".into(), password.clone());
                        ctx.add_finding(
                            "credential",
                            &format!("SSH 口令 {user}:{password}"),
                            &frame,
                            &format!("user={user} password={password}"),
                            "good",
                            Some(extra),
                        );
                    } else if method == "publickey" {
                        ctx.report(
                            &format!(
                                "帧 {frame} SSH 公钥认证 [{direction}] 用户={user} 算法={}",
                                event.algorithm
                            ),
                            "info",
                        );
                    } else if !method.is_empty() {
                        ctx.report(
                            &format!(
                                "帧 {frame} SSH 认证 [{direction}] 用户={user} 方法={method}"
                            ),
                            "info",
                        );
                    }
                    timeline.push(format!("{frame_dash}\trequest\t{user}\t{method}"));
                } else if event.kind == "failure" {
                    ctx.report(
                        &format!("帧 {frame} SSH 认证失败 [{direction}] 用户={user}"),
                        "warn",
                    );
                    timeline.push(format!("{frame_dash}\tfailure\t{user}\t"));
                    if reported_brute.contains(&user) {
                        continue;
                    }
                    let count = count_for(&failures, &event.user);
                    if count as i64 >= threshold {
                        reported_brute.insert(user.clone());
                        ctx.report(
                            &format!("SSH 用户 {user} 认证失败 {count} 次，疑似爆破"),
                            "warn",
                        );
                        let mut extra = std::collections::BTreeMap::new();
                        extra.insert("protocol".into(), "ssh".into());
                        extra.insert("account".into(), user.clone());
                        extra.insert("failures".into(), count.to_string());
                        ctx.add_finding(
                            "protocol",
                            &format!("疑似 SSH 爆破 用户 {user} 失败 {count} 次"),
                            &frame,
                            &format!("user={user} failures={count} threshold={threshold}"),
                            "warn",
                            Some(extra),
                        );
                    }
                } else if event.kind == "success" {
                    ctx.report(
                        &format!("帧 {frame} SSH 认证成功 [{direction}] 用户={user}"),
                        "good",
                    );
                    let mut extra = std::collections::BTreeMap::new();
                    extra.insert("protocol".into(), "ssh".into());
                    extra.insert("account".into(), user.clone());
                    ctx.add_finding(
                        "protocol",
                        &format!("SSH 认证成功 {user}"),
                        &frame,
                        "",
                        "good",
                        Some(extra),
                    );
                    timeline.push(format!("{frame_dash}\tsuccess\t{user}\t"));
                }
            }
        }
    }

    if !timeline.is_empty() {
        let text = format!("{}\n", timeline.join("\n"));
        let _ = ctx.write_output("ssh_auth_timeline.txt", text.as_bytes());
        ctx.report(
            &format!(
                "SSH 认证时间线 {} 条事件，已写入 ssh_auth_timeline.txt",
                timeline.len()
            ),
            "info",
        );
    }
    if !passwords.is_empty() {
        ctx.report(
            &format!("提取到 {} 个 SSH 明文口令", passwords.len()),
            "good",
        );
    }
    if timeline.is_empty() {
        ctx.report(
            "没有解析出 SSH 认证事件（会话可能在 banner 后立即加密）",
            "warn",
        );
    }
    ctx.set_progress(100);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ssh_string(value: &[u8]) -> Vec<u8> {
        let mut out = (value.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(value);
        out
    }

    fn ssh_packet(msg_type: u8, body: &[u8]) -> Vec<u8> {
        let payload = [&[msg_type], body].concat();
        let padding: usize = 4;
        let packet_len = (1 + payload.len() + padding) as u32;
        let mut out = packet_len.to_be_bytes().to_vec();
        out.push(padding as u8);
        out.extend_from_slice(&payload);
        out.extend(std::iter::repeat(0u8).take(padding));
        out
    }

    #[test]
    fn parses_banner_and_kexinit() {
        let banner = b"SSH-2.0-OpenSSH_9.6 test comment\r\n";
        let (fields, end) = parse_banner(banner, 0).unwrap();
        assert_eq!(fields.protocol, "2.0");
        assert_eq!(fields.software, "OpenSSH_9.6");
        assert_eq!(fields.comment, "test comment");
        assert_eq!(end, banner.len());

        let (fields, _) = parse_banner(b"SSH-2.0\r\n", 0).unwrap();
        assert_eq!(fields.protocol, "2.0");
        assert_eq!(fields.software, "");
        assert_eq!(fields.comment, "");

        let mut payload = vec![0u8; 16];
        for name in ["curve25519-sha256", "ssh-ed25519", "aes128-ctr", "hmac-sha2-256", "none", ""] {
            if name.is_empty() {
                payload.extend_from_slice(&ssh_string(b""));
            } else {
                payload.extend_from_slice(&ssh_string(name.as_bytes()));
            }
        }
        let fields = parse_kexinit(&payload);
        assert_eq!(fields.kex_algorithms, vec!["curve25519-sha256"]);
        assert_eq!(fields.server_host_key_algorithms, vec!["ssh-ed25519"]);
    }

    #[test]
    fn parses_userauth_and_events() {
        let mut body = Vec::new();
        body.extend_from_slice(&ssh_string(b"alice"));
        body.extend_from_slice(&ssh_string(b"ssh-connection"));
        body.extend_from_slice(&ssh_string(b"password"));
        body.push(0);
        body.extend_from_slice(&ssh_string(b"secret"));
        let fields = parse_userauth_request(&body);
        assert_eq!(fields.user.as_deref(), Some("alice"));
        assert_eq!(fields.password.as_deref(), Some("secret"));

        let mut data = b"SSH-2.0-OpenSSH_9.6\r\n".to_vec();
        data.extend_from_slice(&ssh_packet(50, &body));
        data.extend_from_slice(&ssh_packet(51, &ssh_string(b"password")));
        data.extend_from_slice(&ssh_packet(52, b""));
        let messages = parse_stream(&data, None::<&fn(usize) -> String>);
        assert_eq!(messages[0].kind, "banner");
        assert_eq!(messages[1].type_name(), "USERAUTH_REQUEST");
        let events = auth_events(&messages);
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].user, "alice");
        assert_eq!(events[1].kind, "failure");
        assert_eq!(events[2].kind, "success");
        let counts = failure_counts(&events);
        assert_eq!(count_for(&counts, "alice"), 1);
    }

    #[test]
    fn stops_at_newkeys() {
        let mut data = ssh_packet(21, b"");
        data.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef, 1, 2, 3]);
        let messages = parse_stream(&data, None::<&fn(usize) -> String>);
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[1].kind, "encrypted");
        assert_eq!(messages[1].fields.remaining, Some(7));
    }
}
