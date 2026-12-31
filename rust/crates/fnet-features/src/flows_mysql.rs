//! MySQL flow handler (port of the MySQL parts of ``fnet/features/flows.py``).

use std::collections::BTreeSet;

use fnet_core::context::FeatureContext;

use crate::common::{clean_cell, table};
use crate::mysql;
use crate::query_cache;
use crate::stream::stream_rows;
use crate::util::py_mysql_err_str;

fn fields_vec(fields: &[&str]) -> Vec<String> {
    fields.iter().map(|item| item.to_string()).collect()
}

fn rows(ctx: &FeatureContext, fields: &[&str], filter: &str) -> Vec<Vec<String>> {
    let list = fields_vec(fields);
    query_cache::rows(ctx, &list, filter, 100_000, None)
}

fn path_name(value: &str) -> String {
    // Python ``Path(value).name`` (POSIX semantics).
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
        "local_infile.bin".to_string()
    } else {
        mapped
    }
}

pub fn mysql(ctx: &mut FeatureContext) {
    let query_fields = fields_vec(&[
        "frame.number",
        "mysql.query",
        "mysql.user",
        "mysql.schema",
        "mysql.packet_length",
    ]);
    let query_rows = rows(
        ctx,
        &[
            "frame.number",
            "mysql.query",
            "mysql.user",
            "mysql.schema",
            "mysql.packet_length",
        ],
        "mysql",
    );
    table(ctx, "MySQL 查询", &query_fields, &query_rows, 300, 160);
    query_cache::payload_lines(
        ctx,
        "MySQL 原始载荷",
        "mysql",
        &fields_vec(&["tcp.payload"]),
        300,
        0.55,
    );
    let data = rows(ctx, &["mysql.user", "mysql.schema"], "mysql");
    let mut users: BTreeSet<String> = BTreeSet::new();
    for row in &data {
        if let Some(user) = row.first().filter(|value| !value.is_empty()) {
            users.insert(user.clone());
        }
    }
    if !users.is_empty() {
        let list: Vec<String> = users.iter().cloned().collect();
        ctx.report(&format!("MySQL 用户: {}", list.join(", ")), "good");
        for user in list {
            let mut extra = std::collections::BTreeMap::new();
            extra.insert("protocol".to_string(), "mysql".to_string());
            extra.insert("account".to_string(), user.clone());
            ctx.add_finding(
                "credential",
                &format!("MySQL 用户 {user}"),
                "",
                "",
                "good",
                Some(extra),
            );
        }
    }
    mysql_sessions(ctx);
}

fn mysql_sessions(ctx: &mut FeatureContext) {
    let streams = stream_rows(ctx, "mysql or tcp.port == 3306", 80_000, None);
    if streams.is_empty() {
        return;
    }
    let summary = mysql::summarise_stream(&streams);
    if summary.host.is_empty() {
        return;
    }
    let host = summary.host.clone();
    let port_text = if summary.port != 0 {
        summary.port.to_string()
    } else {
        String::new()
    };
    ctx.report(
        &format!("===== MySQL 会话 {host}:{port_text} ====="),
        "good",
    );
    let version = summary.server_version.clone();
    let plugin = summary.auth_plugin.clone();
    if !version.is_empty() || !plugin.is_empty() {
        ctx.report(
            &format!(
                "服务端版本: {}，认证插件: {}",
                if version.is_empty() { "?" } else { &version },
                if plugin.is_empty() { "?" } else { &plugin }
            ),
            "info",
        );
    }
    for user in &summary.users {
        ctx.report(&format!("登录用户: {user}"), "good");
        let mut extra = std::collections::BTreeMap::new();
        extra.insert("protocol".to_string(), "mysql".to_string());
        extra.insert("account".to_string(), user.clone());
        extra.insert("host".to_string(), host.clone());
        extra.insert("port".to_string(), port_text.clone());
        ctx.add_finding(
            "credential",
            &format!("MySQL 登录用户 {user} @ {host}:{port_text}"),
            "",
            "",
            "good",
            Some(extra),
        );
    }
    if !summary.databases.is_empty() {
        ctx.report(
            &format!("数据库: {}", summary.databases.join(", ")),
            "info",
        );
    }
    if !summary.queries.is_empty() {
        ctx.report(&format!("SQL 语句 {} 条", summary.queries.len()), "info");
        for query in summary.queries.iter().take(100) {
            ctx.report(&format!("  {}", clean_cell(query, 300)), "info");
        }
        let text = summary.queries.join("\n");
        let _ = ctx.write_output_text("mysql_queries.txt", &text);
    }
    if !summary.result_sets.is_empty() {
        let mut lines: Vec<String> = Vec::new();
        for result in summary.result_sets.iter().take(50) {
            let query = if result.query.is_empty() {
                "(no query)"
            } else {
                &result.query
            };
            lines.push(format!("-- {query}"));
            if !result.columns.is_empty() {
                lines.push(result.columns.join(" | "));
            }
            for row in result.rows.iter().take(200) {
                let cells: Vec<String> = row
                    .iter()
                    .map(|cell| cell.clone().unwrap_or_default())
                    .collect();
                lines.push(cells.join(" | "));
            }
            if let Some(error) = &result.error {
                lines.push(format!(
                    "错误: {}",
                    py_mysql_err_str(error.code, &error.sql_state, &error.message)
                ));
            }
        }
        let _ = ctx.write_output_text("mysql_results.txt", &lines.join("\n"));
        ctx.report(
            &format!(
                "结果集 {} 个，已写入 mysql_results.txt",
                summary.result_sets.len()
            ),
            "info",
        );
    }
    for entry in &summary.local_infiles {
        let raw_name = if entry.filename.is_empty() {
            "local_infile.bin".to_string()
        } else {
            entry.filename.clone()
        };
        let name = path_name(&raw_name);
        let name = if name.is_empty() {
            "local_infile.bin".to_string()
        } else {
            name
        };
        let safe = safe_artifact_name(&name);
        if !entry.data.is_empty() {
            let _ = ctx.write_output(&format!("mysql_local_infile_{safe}"), &entry.data);
            ctx.report(
                &format!(
                    "LOAD DATA LOCAL INFILE 内容已保存: {name} ({} 字节)",
                    entry.size
                ),
                "good",
            );
            ctx.add_finding(
                "file",
                &format!("MySQL LOCAL INFILE 上传 {name}"),
                "",
                "",
                "warn",
                None,
            );
        }
    }
    for entry in &summary.load_file_results {
        let values: Vec<String> = entry
            .values
            .iter()
            .filter_map(|value| value.clone())
            .filter(|value| !value.is_empty())
            .collect();
        if values.is_empty() {
            continue;
        }
        let text = values.join("\n");
        ctx.report(
            &format!(
                "LOAD_FILE 结果 ({}): {}",
                clean_cell(&entry.query, 120),
                clean_cell(&text, 300)
            ),
            "good",
        );
        let mut extra = std::collections::BTreeMap::new();
        extra.insert("protocol".to_string(), "mysql".to_string());
        extra.insert("query".to_string(), entry.query.clone());
        ctx.add_finding(
            "file",
            "MySQL LOAD_FILE 读取文件",
            "",
            &clean_cell(&text, 400),
            "warn",
            Some(extra),
        );
    }
}
