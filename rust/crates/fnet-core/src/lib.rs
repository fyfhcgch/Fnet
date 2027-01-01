//! Core library for the Rust port of Fnet.
//!
//! Modules mirror the Python package layout:
//! paths/config/registry/findings/report/tshark/pcap/logfile/context/job.

pub mod codec;
pub mod config;
pub mod context;
pub mod findings;
pub mod flag;
pub mod handler;
pub mod job;
pub mod logger;
pub mod logfile;
pub mod output;
pub mod paths;
pub mod pcap;
pub mod registry;
pub mod report;
pub mod rules;
pub mod tshark;
pub mod webapi;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const APP_NAME: &str = "Fnet";
pub const APP_DISPLAY_NAME: &str = "Fnet - CTF 流量分析工具箱";

pub use context::{CancelToken, CancelledError, FeatureContext};
pub use findings::Finding;
pub use handler::{HandlerFn, HandlerOutcome, HandlerRegistry};
pub use job::{Job, JobError, JobFeature, JobManager};
pub use registry::{Category, Feature, CATEGORIES, FEATURES};
pub use tshark::{ToolBox, TShark};
