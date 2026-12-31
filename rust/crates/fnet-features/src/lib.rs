//! Feature handlers for the Rust port of Fnet.
//!
//! Handlers are registered into [`fnet_core::handler::HandlerRegistry`] by
//! [`handler_registry`]; unported handlers are handled by the registry itself
//! (warn + continue).

pub mod codec;
pub mod common;
pub mod crypto;
pub mod cs;
pub mod entropy;
pub mod http;
pub mod openssl_enc;
pub mod openssl_file;
pub mod quicinit;
pub mod rdp;
pub mod text_scan;
pub mod tls;
pub mod tlsdeep;
pub mod wifi;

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
    registry.register("tls.decrypt", tls::decrypt as HandlerFn);
    registry.register("tls.quic", tls::quic as HandlerFn);
    registry.register("wifi.crack", wifi::crack as HandlerFn);
    registry.register("cs.analyze", cs::analyze as HandlerFn);
    registry.register("rdp.handler", rdp::handler as HandlerFn);
    registry.register(
        "openssl_file.detect_encrypted_files",
        openssl_file::detect_encrypted_files as HandlerFn,
    );
    registry
}

/// True when ``handler`` is either registered or a known Python-only handler.
pub fn is_known_handler(registry: &HandlerRegistry, handler: &str) -> bool {
    registry.contains(handler) || KNOWN_EXTRA_HANDLERS.contains(&handler)
}
