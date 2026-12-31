//! Feature handlers for the Rust port of Fnet.
//!
//! Handlers are registered into [`fnet_core::handler::HandlerRegistry`] by
//! [`handler_registry`]; unported handlers are handled by the registry itself
//! (warn + continue).

pub mod arp;
pub mod audit;
pub mod codec;
pub mod common;
pub mod crypto;
pub mod evidence;
pub mod flag_deep;
pub mod flows;
pub mod flows_mail;
pub mod flows_mysql;
pub mod forensics;
pub mod http;
pub mod http_files;
pub mod logs;
pub mod mail;
pub mod mysql;
pub mod payload_bin;
pub mod pyutil;
pub mod sql;
pub mod stream;
pub mod text_decode;
pub mod text_scan;
pub mod tunnel;
pub mod util;
pub mod webshell;
pub mod webshell_rules;

use fnet_core::handler::{HandlerFn, HandlerRegistry};

/// Handlers that exist in the Python package without a registry checkbox and
/// may be selected directly via ``--features`` / ``POST /api/analyze``.
pub const KNOWN_EXTRA_HANDLERS: &[&str] = &[
    "webshell.decrypt",
    "flows.http_login",
    "protocols.credentials",
    "protocols.redis",
    "protocols.postgres",
    "protocols.mongodb",
    "protocols.ldap",
    "protocols.smb2",
    "protocols.websocket",
    "protocols.http2",
    "protocols.detect",
    "text_scan.deep",
    "forensics.correlate",
    "forensics.timeline",
    "tls.quic",
    "ics.mms",
];

/// Build the registry of handlers implemented in Rust so far.
pub fn handler_registry() -> HandlerRegistry {
    let mut registry = HandlerRegistry::new();
    registry.register(
        "text_scan.keyword_scan",
        text_scan::keyword_scan as HandlerFn,
    );
    registry.register("http.extract", http::extract as HandlerFn);
    registry.register("http.export_files", http_files::export_files as HandlerFn);
    registry.register("flows.http_login", http::http_login as HandlerFn);
    registry.register("webshell.shiro", webshell::shiro as HandlerFn);
    registry.register("webshell.decrypt", webshell::decrypt as HandlerFn);
    registry.register("sql.blind", sql::blind as HandlerFn);
    registry.register("sql.binary", sql::binary as HandlerFn);
    registry.register("sql.log_analysis", sql::log_analysis as HandlerFn);
    registry.register("text_scan.deep", flag_deep::deep_scan as HandlerFn);
    registry.register("logs.summary", logs::summary as HandlerFn);
    registry.register("logs.entities", logs::entities as HandlerFn);
    registry.register("logs.anomalies", logs::anomalies as HandlerFn);
    registry.register("logs.iocs", logs::iocs as HandlerFn);
    registry.register("audit.correlate", audit::correlate as HandlerFn);
    registry.register("forensics.log_import", evidence::log_import as HandlerFn);
    registry.register("forensics.correlate", forensics::correlate as HandlerFn);
    registry.register("forensics.timeline", forensics::timeline as HandlerFn);
    registry.register("flows.tcp", flows::tcp as HandlerFn);
    registry.register("flows.udp", flows::udp as HandlerFn);
    registry.register("flows.dns", flows::dns as HandlerFn);
    registry.register("flows.icmp", flows::icmp as HandlerFn);
    registry.register("flows.telnet", flows::telnet as HandlerFn);
    registry.register("flows.ftp", flows::ftp as HandlerFn);
    registry.register("flows.smtp", flows_mail::smtp as HandlerFn);
    registry.register("flows.mysql", flows_mysql::mysql as HandlerFn);
    registry.register("flows.gtp", flows::gtp as HandlerFn);
    registry.register("flows.scan", flows::scan as HandlerFn);
    registry.register("arp.analyze", arp::analyze as HandlerFn);
    registry
}

/// True when ``handler`` is either registered or a known Python-only handler.
pub fn is_known_handler(registry: &HandlerRegistry, handler: &str) -> bool {
    registry.contains(handler) || KNOWN_EXTRA_HANDLERS.contains(&handler)
}
