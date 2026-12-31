//! SMTP/mail flow handler (port of the SMTP/mail parts of ``fnet/features/flows.py``).

use fnet_core::context::FeatureContext;

use crate::common::{clean_cell, table};
use crate::mail;
use crate::query_cache;
use crate::stream::stream_rows;

fn fields_vec(fields: &[&str]) -> Vec<String> {
    fields.iter().map(|item| item.to_string()).collect()
}

fn path_name(value: &str) -> String {
    if value.is_empty() {
        return String::new();
    }
    let trimmed = value.trim_end_matches('/');
    if trimmed.is_empty() {
        return String::new();
    }
    trimmed.rsplit('/').next().unwrap_or("").to_string()
}

fn safe_artifact_name(name: &str) -> String {
    let mapped: String = name
        .chars()
        .map(|ch| {
            if ch.is_alphanumeric() || matches!(ch, '.' | '_' | '-') {
                ch
            } else {
                '_'
            }
        })
        .take(80)
        .collect();
    if mapped.is_empty() {
        "attachment.bin".to_string()
    } else {
        mapped
    }
}

pub fn smtp(ctx: &mut FeatureContext) {
    let fields = fields_vec(&[
        "frame.number",
        "smtp.req.command",
        "smtp.req.parameter",
        "smtp.response.code",
        "smtp.response.parameter",
    ]);
    let data = query_cache::rows(ctx, &fields, "smtp", 100_000, None);
    table(ctx, "SMTP 命令", &fields, &data, 300, 160);
    query_cache::payload_lines(
        ctx,
        "SMTP 正文",
        "smtp",
        &fields_vec(&["data.data"]),
        800,
        0.55,
    );
    let sender_rows = query_cache::derived_rows(
        ctx,
        "smtp",
        "smtp.req.command == \"MAIL\"",
        &fields_vec(&["smtp.req.parameter"]),
        100_000,
        None,
        |row| row.occurrence_contains("smtp.req.command", "MAIL"),
    );
    for row in &sender_rows {
        if let Some(value) = row.first().filter(|value| !value.is_empty()) {
            ctx.report(&format!("发件人: {value}"), "info");
        }
    }
    mail_sessions(ctx);
}

fn mail_sessions(ctx: &mut FeatureContext) {
    let filter = "smtp or imap or pop or tcp.port == 25 or tcp.port == 465 or tcp.port == 587 or tcp.port == 143 or tcp.port == 993 or tcp.port == 110 or tcp.port == 995";
    let streams = stream_rows(ctx, filter, 80_000, None);
    if streams.is_empty() {
        return;
    }
    let mut found = false;
    for stream in &streams {
        if stream.data.is_empty() {
            continue;
        }
        let summary = mail::mail_summary("", &stream.data);
        let protocol = summary.protocol.clone();
        if !matches!(protocol.as_str(), "smtp" | "imap" | "pop3") {
            continue;
        }
        let interesting = !summary.credentials.is_empty()
            || !summary.messages.is_empty()
            || !summary.mail_from.is_empty()
            || !summary.mailboxes.is_empty()
            || !summary.uids.is_empty();
        if !interesting {
            continue;
        }
        found = true;
        let where_text = format!(
            "{}:{} -> {}:{}",
            stream.src, stream.sport, stream.dst, stream.dport
        );
        ctx.report(
            &format!("===== {} 会话 {where_text} =====", protocol.to_uppercase()),
            "good",
        );
        for item in &summary.credentials {
            let user = item.username.clone();
            let secret = item.password.clone();
            let mechanism = if item.mechanism.is_empty() {
                protocol.clone()
            } else {
                item.mechanism.clone()
            };
            ctx.report(
                &format!("凭据 [{mechanism}] {user}:{secret}"),
                "good",
            );
            let mut extra = std::collections::BTreeMap::new();
            extra.insert("protocol".to_string(), protocol.clone());
            extra.insert("account".to_string(), user.clone());
            extra.insert("secret".to_string(), secret.clone());
            extra.insert("stream".to_string(), stream.stream.clone());
            ctx.add_finding(
                "credential",
                &format!("{} 登录 {user}:{secret}", protocol.to_uppercase()),
                "",
                "",
                "good",
                Some(extra),
            );
        }
        for sender in &summary.mail_from {
            ctx.report(&format!("发件人: {sender}"), "info");
            let mut extra = std::collections::BTreeMap::new();
            extra.insert("protocol".to_string(), protocol.clone());
            ctx.add_finding(
                "mail",
                &format!("{} 发件人 {sender}", protocol.to_uppercase()),
                "",
                "",
                "info",
                Some(extra),
            );
        }
        for recipient in &summary.rcpt_to {
            ctx.report(&format!("收件人: {recipient}"), "info");
        }
        for mailbox in &summary.mailboxes {
            ctx.report(&format!("邮箱: {mailbox}"), "info");
        }
        for entry in &summary.messages {
            let subject = entry.summary.subject.clone();
            let sender = entry.summary.from.clone();
            let subject_cell = clean_cell(&subject, 120);
            let subject_text = if subject_cell.is_empty() {
                "(无主题)".to_string()
            } else {
                subject_cell
            };
            ctx.report(
                &format!(
                    "邮件: {subject_text} 来自 {}",
                    clean_cell(&sender, 80)
                ),
                "info",
            );
            let summary_text = {
                let cell = clean_cell(&subject, 160);
                if cell.is_empty() {
                    "(无主题)".to_string()
                } else {
                    cell
                }
            };
            let mut extra = std::collections::BTreeMap::new();
            extra.insert("protocol".to_string(), protocol.clone());
            extra.insert("mailbox".to_string(), entry.mailbox.clone());
            extra.insert("size".to_string(), entry.size.to_string());
            ctx.add_finding(
                "mail",
                &summary_text,
                "",
                &clean_cell(&sender, 200),
                "info",
                Some(extra),
            );
            let attachments = mail::attachment_entries(Some(&entry.message));
            for attachment in attachments {
                let raw_name = if attachment.filename.is_empty() {
                    "attachment.bin".to_string()
                } else {
                    attachment.filename.clone()
                };
                let name = path_name(&raw_name);
                let name = if name.is_empty() {
                    "attachment.bin".to_string()
                } else {
                    name
                };
                let safe = safe_artifact_name(&name);
                if !attachment.data.is_empty() {
                    let _ = ctx.write_output(
                        &format!(
                            "mail_{}_{protocol}_{safe}",
                            stream.stream
                        ),
                        &attachment.data,
                    );
                }
                ctx.report(
                    &format!(
                        "附件: {name} ({} 字节, MD5 {})",
                        attachment.size, attachment.md5
                    ),
                    "good",
                );
                let mut extra = std::collections::BTreeMap::new();
                extra.insert("protocol".to_string(), protocol.clone());
                extra.insert("filename".to_string(), name.clone());
                extra.insert("size".to_string(), attachment.size.to_string());
                extra.insert("md5".to_string(), attachment.md5.clone());
                ctx.add_finding(
                    "file",
                    &format!("{} 附件 {name}", protocol.to_uppercase()),
                    "",
                    &format!("MD5 {}", attachment.md5),
                    "warn",
                    Some(extra),
                );
            }
        }
    }
    if !found {
        ctx.report("邮件流会话中没有识别出命令、凭据或附件", "info");
    }
}
