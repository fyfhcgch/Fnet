//! Feature handlers for the Rust port of Fnet.
//!
//! Handlers are registered into [`fnet_core::handler::HandlerRegistry`] by
//! [`handler_registry`]; unported handlers are handled by the registry itself
//! (warn + continue).

pub mod arp;
pub mod audit;
pub mod auth_kerberos;
pub mod auth_ntlm;
pub mod bluetooth;
pub mod codec;
pub mod codec_w1f;
pub mod common;
pub mod crypto;
pub mod crypto_w1e;
pub mod crypto_w1f;
pub mod cs;
pub mod entropy;
pub mod evidence;
pub mod flag_deep;
pub mod flows;
pub mod flows_mail;
pub mod flows_mysql;
pub mod forensics;
pub mod http;
pub mod http_files;
pub mod ics;
pub mod logs;
pub mod mail;
pub mod misc;
pub mod mysql;
pub mod openssl_enc;
pub mod openssl_file;
pub mod payload_bin;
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
pub mod protocols;
pub mod protocols_h2;
pub mod protocols_hpack;
pub mod protocols_ws;
pub mod pyutil;
pub mod pyutil_w1g;
pub mod query_cache;
pub mod quicinit;
pub mod rdp;
pub mod smb3;
pub mod sql;
pub mod stream;
pub mod streams;
pub mod text_decode;
pub mod text_scan;
pub mod tls;
pub mod tlsdeep;
pub mod tunnel;
pub mod usb;
pub mod util;
pub mod webshell;
pub mod webshell_rules;
pub mod wifi;

use fnet_core::handler::{HandlerFn, HandlerRegistry};

/// Handlers that exist in the Python package without a registry checkbox and
/// may be selected directly via ``--features`` / ``POST /api/analyze``.
pub const KNOWN_EXTRA_HANDLERS: &[&str] = &[
    "webshell.decrypt",
    "flows.http_login",
    "text_scan.deep",
    "forensics.correlate",
    "forensics.timeline",
    "tls.quic",
    "ics.mms",
];

/// Build the registry of handlers implemented in Rust so far.
pub fn handler_registry() -> HandlerRegistry {
    let mut registry = HandlerRegistry::new();
    registry.register("text_scan.keyword_scan", text_scan::keyword_scan as HandlerFn);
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
    registry.register("tls.decrypt", tls::decrypt as HandlerFn);
    registry.register("tls.quic", tls::quic as HandlerFn);
    registry.register("wifi.crack", wifi::crack as HandlerFn);
    registry.register("cs.analyze", cs::analyze as HandlerFn);
    registry.register("rdp.handler", rdp::handler as HandlerFn);
    registry.register("openssl_file.detect_encrypted_files", openssl_file::detect_encrypted_files as HandlerFn);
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
    registry.register("protocols.redis", protocols::redis as HandlerFn);
    registry.register("protocols.postgres", protocols::postgres as HandlerFn);
    registry.register("protocols.mongodb", protocols::mongodb as HandlerFn);
    registry.register("protocols.ldap", protocols::ldap as HandlerFn);
    registry.register("protocols.smb2", protocols::smb2 as HandlerFn);
    registry.register("protocols.detect", protocols::detect as HandlerFn);
    registry.register("protocols.credentials", protocols::credentials as HandlerFn);
    registry.register("protocols.websocket", protocols_ws::websocket as HandlerFn);
    registry.register("protocols.http2", protocols_h2::http2 as HandlerFn);
    registry
}

/// True when ``handler`` is either registered or a known Python-only handler.
pub fn is_known_handler(registry: &HandlerRegistry, handler: &str) -> bool {
    registry.contains(handler) || KNOWN_EXTRA_HANDLERS.contains(&handler)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocols_handlers_are_registered_not_extra() {
        let registry = handler_registry();
        for name in [
            "protocols.websocket",
            "protocols.http2",
            "protocols.detect",
            "protocols.redis",
            "protocols.postgres",
            "protocols.mongodb",
            "protocols.ldap",
            "protocols.smb2",
            "protocols.credentials",
        ] {
            assert!(registry.contains(name), "{name} should be registered");
            assert!(
                !KNOWN_EXTRA_HANDLERS.contains(&name),
                "{name} should not remain in KNOWN_EXTRA_HANDLERS"
            );
            assert!(is_known_handler(&registry, name));
        }
    }
}
