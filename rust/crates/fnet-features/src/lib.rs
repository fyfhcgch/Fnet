//! Feature handlers for the Rust port of Fnet.
//!
//! Handlers are registered into [`fnet_core::handler::HandlerRegistry`] by
//! [`handler_registry`]; unported handlers are handled by the registry itself
//! (warn + continue).

pub mod bluetooth;
pub mod common;
pub mod http;
pub mod ics;
pub mod misc;
pub mod pyutil;
pub mod text_scan;
pub mod usb;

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
    registry.register("ics.summary", ics::summary as HandlerFn);
    registry.register("ics.modbus", ics::modbus as HandlerFn);
    registry.register("ics.iecd", ics::iecd as HandlerFn);
    registry.register("ics.mqtt", ics::mqtt as HandlerFn);
    registry.register("ics.omron", ics::omron as HandlerFn);
    registry.register("ics.s7comm", ics::s7comm as HandlerFn);
    registry.register("ics.goose", ics::goose as HandlerFn);
    registry.register("ics.mms", ics::mms as HandlerFn);
    registry.register("usb.keyboard", usb::keyboard as HandlerFn);
    registry.register("usb.mouse", usb::mouse as HandlerFn);
    registry.register("misc.ev3", misc::ev3 as HandlerFn);
    registry.register("misc.scsi", misc::scsi as HandlerFn);
    registry.register("misc.ipid", misc::ipid as HandlerFn);
    registry.register("flows.bluetooth", bluetooth::bluetooth as HandlerFn);
    registry
}

/// True when ``handler`` is either registered or a known Python-only handler.
pub fn is_known_handler(registry: &HandlerRegistry, handler: &str) -> bool {
    registry.contains(handler) || KNOWN_EXTRA_HANDLERS.contains(&handler)
}
