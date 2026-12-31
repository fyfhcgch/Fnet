//! Handler registry mapping ``"module.function"`` names to Rust functions.
//!
//! ``fnet-core`` stays independent of ``fnet-features``: the binary (or the
//! WebUI) builds a [`HandlerRegistry`], registers the ported handlers and
//! hands it to [`crate::job::JobManager`].  Unported handlers log a warning
//! and the job continues, matching the Python behaviour where a broken
//! handler never kills the whole analysis.

use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};

use crate::context::FeatureContext;

pub type HandlerFn = fn(&mut FeatureContext);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandlerOutcome {
    Ok,
    Cancelled,
    Error(String),
    Unported,
}

#[derive(Default)]
pub struct HandlerRegistry {
    handlers: HashMap<&'static str, HandlerFn>,
}

impl HandlerRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, name: &'static str, func: HandlerFn) {
        self.handlers.insert(name, func);
    }

    pub fn contains(&self, name: &str) -> bool {
        self.handlers.contains_key(name)
    }

    pub fn names(&self) -> Vec<&'static str> {
        let mut names: Vec<&'static str> = self.handlers.keys().copied().collect();
        names.sort_unstable();
        names
    }

    /// Run one handler, isolating panics and propagating cancellation.
    pub fn dispatch(&self, ctx: &mut FeatureContext, handler: &str) -> HandlerOutcome {
        let Some(func) = self.handlers.get(handler) else {
            ctx.report(
                &format!("功能 {handler} 尚未迁移到 Rust 版本"),
                "warn",
            );
            return HandlerOutcome::Unported;
        };
        match catch_unwind(AssertUnwindSafe(|| func(ctx))) {
            Ok(()) => {
                if ctx.cancelled() {
                    HandlerOutcome::Cancelled
                } else {
                    HandlerOutcome::Ok
                }
            }
            Err(payload) => {
                if ctx.cancelled() {
                    return HandlerOutcome::Cancelled;
                }
                let message = if let Some(text) = payload.downcast_ref::<&str>() {
                    (*text).to_string()
                } else if let Some(text) = payload.downcast_ref::<String>() {
                    text.clone()
                } else {
                    "handler panic".to_string()
                };
                HandlerOutcome::Error(message)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::context::CancelToken;
    use crate::logger::JobLog;
    use serde_json::Map;
    use std::sync::Arc;

    fn ctx(dir: &std::path::Path, log: Arc<JobLog>) -> FeatureContext {
        FeatureContext::new(
            Arc::new(Config::new(Some(dir.join("config.ini")))),
            log,
            None,
            String::new(),
            Map::new(),
            None,
            CancelToken::new(),
            dir.to_path_buf(),
            "pcap".into(),
        )
    }

    fn ok_handler(ctx: &mut FeatureContext) {
        ctx.report("ran", "info");
    }

    fn panic_handler(_ctx: &mut FeatureContext) {
        panic!("boom");
    }

    #[test]
    fn dispatches_registered_and_unported_handlers() {
        let dir = tempfile::tempdir().unwrap();
        let log = Arc::new(JobLog::new("t", 100));
        let mut registry = HandlerRegistry::new();
        registry.register("demo.ok", ok_handler);
        registry.register("demo.panic", panic_handler);
        assert!(registry.contains("demo.ok"));
        assert_eq!(registry.names(), vec!["demo.ok", "demo.panic"]);

        let mut context = ctx(dir.path(), log.clone());
        assert_eq!(registry.dispatch(&mut context, "demo.ok"), HandlerOutcome::Ok);
        assert_eq!(
            registry.dispatch(&mut context, "no.such"),
            HandlerOutcome::Unported
        );
        let outcome = registry.dispatch(&mut context, "demo.panic");
        assert!(matches!(outcome, HandlerOutcome::Error(message) if message == "boom"));
        let texts: Vec<String> = log.records().into_iter().map(|r| r.text).collect();
        assert!(texts.contains(&"ran".to_string()));
        assert!(texts
            .iter()
            .any(|t| t == "功能 no.such 尚未迁移到 Rust 版本"));
    }

    #[test]
    fn cancellation_after_handler_is_reported() {
        fn cancel_handler(ctx: &mut FeatureContext) {
            ctx.cancel.set();
        }
        let dir = tempfile::tempdir().unwrap();
        let log = Arc::new(JobLog::new("t", 100));
        let mut registry = HandlerRegistry::new();
        registry.register("demo.cancel", cancel_handler);
        let mut context = ctx(dir.path(), log);
        assert_eq!(
            registry.dispatch(&mut context, "demo.cancel"),
            HandlerOutcome::Cancelled
        );
    }
}
