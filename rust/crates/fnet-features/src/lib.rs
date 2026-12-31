//! Feature handlers for the Rust port of Fnet.
//!
//! Handlers are registered into [`fnet_core::handler::HandlerRegistry`] by
//! [`handler_registry`]; unported handlers are handled by the registry itself
//! (warn + continue).

pub mod auth_kerberos;
pub mod auth_ntlm;
pub mod common;
pub mod crypto;
pub mod http;
pub mod proto_c2ext;
pub mod proto_ldap;
pub mod proto_meterpreter;
pub mod proto_mongo;
pub mod proto_pg;
pub mod proto_redis;
pub mod proto_smb;
pub mod proto_snmp;
pub mod proto_ssh;
pub mod proto_winrm;
pub mod smb3;
pub mod streams;
pub mod text_scan;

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
    registry.register("ntlm.extract", auth_ntlm::extract as HandlerFn);
    registry.register("ntlm_verify.verify", auth_ntlm::verify as HandlerFn);
    registry.register("kerberos.parse", auth_kerberos::parse as HandlerFn);
    registry.register("winrm.decrypt", proto_winrm::decrypt as HandlerFn);
    registry.register("ldap.analyze", proto_ldap::analyze as HandlerFn);
    registry.register("smb.analyze", proto_smb::analyze_smb as HandlerFn);
    registry.register("smb_intel.analyze", proto_smb::analyze_smb_intel as HandlerFn);
    registry.register("smb_password.analyze", proto_smb::analyze_smb_password as HandlerFn);
    registry.register("mongodb.analyze", proto_mongo::analyze as HandlerFn);
    registry.register("postgres.analyze", proto_pg::analyze as HandlerFn);
    registry.register("redis.analyze", proto_redis::analyze as HandlerFn);
    registry.register("ssh.analyze", proto_ssh::analyze as HandlerFn);
    registry.register("snmp.analyze", proto_snmp::analyze as HandlerFn);
    registry.register("meterpreter.analyze", proto_meterpreter::analyze as HandlerFn);
    registry.register("c2ext.analyze", proto_c2ext::analyze as HandlerFn);
    registry
}

/// True when ``handler`` is either registered or a known Python-only handler.
pub fn is_known_handler(registry: &HandlerRegistry, handler: &str) -> bool {
    registry.contains(handler) || KNOWN_EXTRA_HANDLERS.contains(&handler)
}
