//! Configuration handling (``assets/config.ini`` + user overrides).
//!
//! Mirrors ``fnet/config.py``: same sections, same defaults, atomic save and
//! Chinese error messages.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use parking_lot::{Mutex, RwLock};
use serde_json::{Map, Value};

use crate::paths::{default_config, ensure_dirs, user_config};

static SAVE_LOCK: Mutex<()> = Mutex::new(());

/// Built-in keyword set.  It covers the encodings CTF players expect to be
/// recognised out of the box.
pub const DEFAULT_REGMATCH: &str = r#"(flag\{.+?\}|ctfshow\{.+?\}|hgame\{.+?\}|begin\{.+?\}|ctf\{.+?\});666c6167\w+;(Zmxh[\w+/\=]+|TVpXR0[\w+/\=]+|MZWGCZ[\w+/\=]+);&#102.+;flag\W7B.+\W7D;102 108 52 103( \d+)+;102 49 97 103( \d+)+;10210852103(\d+)+;10210897103;1024952103;1024997103;103 97 109 101;10397109101;107 101 121;107101121;112 97 115 115;11297115115;43 54 46;435446;46 31 34 47;46 31 41 47;46 4C 34 47;46 4C 41 47;46313447;46314147;464C3447;464C4147;47 41 4D 45;47414D45;4B 45 59;4B4559;50 41 53 53;50415353;63 74 66;637466;66 31 34 67;66 31 61 67;66 6C 34 67;66 6C 61 67;66313467;66316167;666C3467;666C6167;67 61 6D 65;67616D65;6B 65 79;6B6579;70 61 73 73;70617373;99 116 102;99116102;@IH<;A2V5;AO.MG;ASIS;CGFZC;CNFF;CTF;F#S<;F14G;F1AG;FL4G;GAME;KEY;MZWGCZ;PASS;PGS;Q0NURG;Q1RG;R0FNR;RJE0R;RJFBR;RKW0R;RKXBR;RLX;S0VZ;S69T;S6NT;SEC;SY9T;SYNT;TNZR;U.C5EC;UEFTU;W^7?+;Y3RM;Z2FTZ;ZABAMAWA;ZJE0Z;ZJFHZ;ZMW0Z;ZMXHZ;504b0304;select;flag"#;

/// Default grace period (seconds) protecting recently modified uploads.
pub const DEFAULT_MAINTENANCE_UPLOAD_GRACE_SECS: u64 = 600;

const DEFAULT_SECTIONS: &[(&str, &[(&str, &str)])] = &[
    (
        "config",
        &[
            ("regmatch", DEFAULT_REGMATCH),
            ("passwddir", "wordlists/top25000.txt"),
            ("hashcat_workload", "3"),
            ("hashcat_optimized", "1"),
            ("hashcat_force", "0"),
            ("hashcat_timeout", "300"),
            ("hashcat_extra", ""),
            ("javapath", "java"),
            ("font", "JetBrains Mono"),
            ("font_size", "12"),
            ("theme", "dark"),
            ("thread_count", "50"),
            ("feature_parallelism", "0"),
            ("tshark", ""),
            ("wireshark", ""),
            ("host", "127.0.0.1"),
            ("port", "8765"),
            ("open_browser", "1"),
            ("max_upload_mb", "1024"),
            ("allowed_hosts", ""),
            ("sql_success", ""),
            ("sql_time_threshold", "1.0"),
            ("tshark_cache", "1"),
            ("tshark_mem_cache", "1"),
            ("tshark_mem_cache_max_mb", "32"),
            ("tshark_protocol_prefilter", "1"),
            ("tshark_max_concurrency", "0"),
            ("tshark_cache_max_mb", "512"),
            ("tshark_cache_ttl_days", "14"),
            ("maintenance_upload_grace_secs", "600"),
            ("tshark_retry", "1"),
            ("tshark_timeout", "600"),
            ("tshark_max_field_kb", "256"),
            ("tshark_max_rows", "2000000"),
            ("shards", "1"),
            ("language", "zh"),
        ],
    ),
    ("plugins", &[("execute_cmd", "{}")]),
    (
        "intel",
        &[
            ("provider", ""),
            ("vt_api_key", ""),
            ("otx_api_key", ""),
            ("vt_min_malicious", "3"),
            ("otx_min_pulses", "1"),
            ("timeout", "10"),
            ("vt_interval", "15"),
        ],
    ),
    (
        "paths",
        &[
            ("tls_keylog", ""),
            ("tls_private_key", ""),
            ("tls_key_passphrase", ""),
            ("cobaltstrike_keys", ""),
            ("rdp_keylog", ""),
            ("rdp_private_key", ""),
            ("antsword_rsa_public_key", ""),
            ("minidump", ""),
            ("rules_file", ""),
            ("live_interface", ""),
            ("hashcat", ""),
            ("john", ""),
            ("aircrack", ""),
            ("foremost", ""),
            ("pcapfix", ""),
            ("etl2pcapng", ""),
        ],
    ),
    ("recent", &[("files", "")]),
];

#[derive(Debug, Clone)]
pub struct Config {
    pub path: PathBuf,
    /// Shared section store: clones (and every `Arc<Config>` held by the
    /// ToolBox / JobManager / handlers) observe live updates from
    /// ``POST /api/config`` and ``reload_config`` without restarting.
    sections: Arc<RwLock<Vec<(String, Vec<(String, String)>)>>>,
    pub load_error: String,
    pub save_error: String,
}

fn sections_index(sections: &[(String, Vec<(String, String)>)], section: &str) -> Option<usize> {
    sections.iter().position(|(name, _)| name == section)
}

fn sections_set(
    sections: &mut Vec<(String, Vec<(String, String)>)>,
    section: &str,
    key: &str,
    value: &str,
) {
    let index = match sections_index(sections, section) {
        Some(index) => index,
        None => {
            sections.push((section.to_string(), Vec::new()));
            sections.len() - 1
        }
    };
    let entries = &mut sections[index].1;
    if let Some((_, existing)) = entries.iter_mut().find(|(name, _)| name == key) {
        *existing = value.to_string();
    } else {
        entries.push((key.to_string(), value.to_string()));
    }
}

impl Default for Config {
    fn default() -> Self {
        Self::new(None)
    }
}

impl Config {
    pub fn new(path: Option<PathBuf>) -> Self {
        let path = path.map(|p| expand_config_path(&p)).unwrap_or_else(user_config);
        let mut config = Config {
            path,
            sections: Arc::new(RwLock::new(Vec::new())),
            load_error: String::new(),
            save_error: String::new(),
        };
        {
            let mut sections = config.sections.write();
            for (section, values) in DEFAULT_SECTIONS {
                let entries = values
                    .iter()
                    .map(|(key, value)| (key.to_string(), value.to_string()))
                    .collect();
                sections.push((section.to_string(), entries));
            }
        }
        config.load();
        config
    }

    /// Read the config file, returning the Chinese error message ("" on success).
    pub fn load(&mut self) -> String {
        self.load_error.clear();
        let _ = ensure_dirs();
        if !self.path.exists() {
            let default = default_config();
            if default.exists() {
                if let Err(exc) = fs::copy(&default, &self.path) {
                    self.load_error = format!(
                        "无法读取配置文件 {}：{}（请检查路径是否存在、是否有读写权限）",
                        self.path.display(),
                        exc
                    );
                    return self.load_error.clone();
                }
            }
        }
        if !self.path.exists() {
            return self.load_error.clone();
        }
        let text = match fs::read_to_string(&self.path) {
            Ok(text) => text,
            Err(exc) => {
                self.load_error = format!(
                    "无法读取配置文件 {}：{}（请检查路径是否存在、是否有读写权限）",
                    self.path.display(),
                    exc
                );
                return self.load_error.clone();
            }
        };
        if let Err(exc) = self.parse_ini(&text) {
            self.load_error = format!("配置文件格式错误 {}：{}", self.path.display(), exc);
        }
        self.load_error.clone()
    }

    fn parse_ini(&mut self, text: &str) -> Result<(), String> {
        let mut sections = self.sections.read().clone();
        let mut current: Option<String> = None;
        let mut last_key: Option<String> = None;
        for (lineno, raw) in text.lines().enumerate() {
            if raw.starts_with(' ') || raw.starts_with('\t') {
                let continuation = raw.trim();
                if !continuation.is_empty() && !continuation.starts_with('#') {
                    if let (Some(section), Some(key)) = (current.as_ref(), last_key.as_ref()) {
                        if let Some(index) = sections_index(&sections, section) {
                            if let Some((_, value)) = sections[index]
                                .1
                                .iter_mut()
                                .find(|(name, _)| name == key)
                            {
                                value.push('\n');
                                value.push_str(continuation);
                                continue;
                            }
                        }
                    }
                }
                if continuation.is_empty() {
                    continue;
                }
            }
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if line.starts_with('[') {
                if !line.ends_with(']') {
                    return Err(format!("第 {} 行缺少 ']'", lineno + 1));
                }
                let name = line[1..line.len() - 1].trim().to_string();
                if name.is_empty() {
                    return Err(format!("第 {} 行节名为空", lineno + 1));
                }
                if sections_index(&sections, &name).is_none() {
                    sections.push((name.clone(), Vec::new()));
                }
                current = Some(name);
                last_key = None;
                continue;
            }
            let Some(section) = current.clone() else {
                return Err(format!("第 {} 行不在任何配置节内", lineno + 1));
            };
            let split = line
                .split_once('=')
                .or_else(|| line.split_once(':'));
            let Some((key, value)) = split else {
                return Err(format!("第 {} 行缺少分隔符", lineno + 1));
            };
            let key = key.trim();
            if key.is_empty() {
                return Err(format!("第 {} 行键名为空", lineno + 1));
            }
            let value = value.trim().to_string();
            sections_set(&mut sections, &section, key, &value);
            last_key = Some(key.to_string());
        }
        *self.sections.write() = sections;
        Ok(())
    }

    /// Atomically write the config back (temp file in the same directory).
    pub fn save(&mut self) -> bool {
        self.save_error.clear();
        let _ = ensure_dirs();
        let _guard = SAVE_LOCK.lock();
        let mut body = String::new();
        {
            let sections = self.sections.read();
            for (index, (section, entries)) in sections.iter().enumerate() {
                if index > 0 {
                    body.push('\n');
                }
                body.push('[');
                body.push_str(section);
                body.push_str("]\n");
                for (key, value) in entries {
                    body.push_str(key);
                    body.push_str(" = ");
                    body.push_str(&value.replace('\n', "\n\t"));
                    body.push('\n');
                }
            }
        }
        let result = (|| -> std::io::Result<()> {
            let parent = self
                .path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."));
            fs::create_dir_all(&parent)?;
            let mut temp = tempfile_path(&parent, &self.path);
            let mut file = fs::File::create(&temp)?;
            file.write_all(body.as_bytes())?;
            file.flush()?;
            drop(file);
            match fs::rename(&temp, &self.path) {
                Ok(()) => Ok(()),
                Err(exc) => {
                    let _ = fs::remove_file(&temp);
                    temp.clear();
                    Err(exc)
                }
            }
        })();
        match result {
            Ok(()) => true,
            Err(exc) => {
                self.save_error = format!("无法保存配置文件 {}：{}", self.path.display(), exc);
                false
            }
        }
    }

    pub fn get(&self, key: &str, section: &str, fallback: &str) -> String {
        let sections = self.sections.read();
        if let Some(index) = sections_index(&sections, section) {
            if let Some((_, value)) = sections[index]
                .1
                .iter()
                .find(|(name, _)| name == key)
            {
                return value.clone();
            }
        }
        fallback.to_string()
    }

    pub fn get_int(&self, key: &str, section: &str, fallback: i64) -> i64 {
        self.get(key, section, &fallback.to_string())
            .trim()
            .parse::<i64>()
            .unwrap_or(fallback)
    }

    pub fn get_float(&self, key: &str, section: &str, fallback: f64) -> f64 {
        self.get(key, section, &fallback.to_string())
            .trim()
            .parse::<f64>()
            .unwrap_or(fallback)
    }

    pub fn get_bool(&self, key: &str, section: &str, fallback: bool) -> bool {
        let default = if fallback { "1" } else { "0" };
        let raw = self.get(key, section, default).trim().to_lowercase();
        matches!(raw.as_str(), "1" | "true" | "yes" | "on")
    }

    /// Grace period (seconds) during which recently modified uploads are kept
    /// by maintenance cleanup. `0` disables the grace period.
    pub fn maintenance_upload_grace_secs(&self) -> u64 {
        self.get_int(
            "maintenance_upload_grace_secs",
            "config",
            DEFAULT_MAINTENANCE_UPLOAD_GRACE_SECS as i64,
        )
        .max(0) as u64
    }

    pub fn set(&mut self, key: &str, value: &str, section: &str) {
        sections_set(&mut self.sections.write(), section, key, value);
    }

    pub fn set_many(&mut self, values: &[(&str, &str)], section: &str) {
        for (key, value) in values {
            self.set(key, value, section);
        }
    }

    /// The "interesting keyword" patterns used by the scanner.
    pub fn regmatch(&self) -> Vec<String> {
        let raw = self.get("regmatch", "config", "");
        raw.split(';')
            .filter(|part| !part.is_empty())
            .map(str::to_string)
            .collect()
    }

    pub fn as_dict(&self, section: &str) -> Map<String, Value> {
        let mut out = Map::new();
        let sections = self.sections.read();
        if let Some(index) = sections_index(&sections, section) {
            for (key, value) in &sections[index].1 {
                out.insert(key.clone(), Value::String(value.clone()));
            }
        }
        out
    }

    pub fn as_string_map(&self, section: &str) -> Vec<(String, String)> {
        let sections = self.sections.read();
        sections_index(&sections, section)
            .map(|index| sections[index].1.clone())
            .unwrap_or_default()
    }

    pub fn recent_files(&self) -> Vec<String> {
        self.get("files", "recent", "")
            .split('\n')
            .filter(|part| !part.is_empty())
            .map(str::to_string)
            .collect()
    }

    pub fn add_recent(&mut self, path: &str) {
        let mut items = vec![path.to_string()];
        for item in self.recent_files() {
            if item != path {
                items.push(item);
            }
        }
        items.truncate(12);
        self.set("files", &items.join("\n"), "recent");
    }
}

fn expand_config_path(path: &Path) -> PathBuf {
    crate::paths::expanduser(&path.to_string_lossy())
}

fn tempfile_path(parent: &Path, target: &Path) -> PathBuf {
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "config.ini".to_string());
    let mut seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
        ^ (std::process::id() as u128);
    for attempt in 0..1000 {
        let candidate = parent.join(format!(".{}.{}.{}.tmp", name, seed, attempt));
        if !candidate.exists() {
            return candidate;
        }
        seed = seed.wrapping_add(1);
    }
    parent.join(format!(".{}.{}.tmp", name, std::process::id()))
}

pub fn load_config() -> Config {
    Config::new(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_config() -> (tempfile::TempDir, Config) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.ini");
        let config = Config {
            path,
            sections: Arc::new(RwLock::new(Vec::new())),
            load_error: String::new(),
            save_error: String::new(),
        };
        {
            let mut sections = config.sections.write();
            for (section, values) in DEFAULT_SECTIONS {
                sections.push((
                    section.to_string(),
                    values
                        .iter()
                        .map(|(k, v)| (k.to_string(), v.to_string()))
                        .collect(),
                ));
            }
        }
        (dir, config)
    }

    #[test]
    fn defaults_match_python() {
        let (_dir, config) = temp_config();
        assert_eq!(config.get("port", "config", ""), "8765");
        assert_eq!(config.get_int("port", "config", 0), 8765);
        assert!(config.get_bool("tshark_cache", "config", false));
        assert_eq!(config.get("theme", "config", ""), "dark");
        assert_eq!(config.get("language", "config", ""), "zh");
        assert_eq!(config.get("passwddir", "config", ""), "wordlists/top25000.txt");
        assert_eq!(config.get("allowed_hosts", "config", ""), "");
        assert_eq!(config.get("rules_file", "paths", ""), "");
        assert_eq!(config.get("execute_cmd", "plugins", ""), "{}");
        assert_eq!(config.get("vt_interval", "intel", ""), "15");
        let rules = config.regmatch();
        assert_eq!(rules.len(), 95);
        assert_eq!(rules[0], r"(flag\{.+?\}|ctfshow\{.+?\}|hgame\{.+?\}|begin\{.+?\}|ctf\{.+?\})");
        assert_eq!(rules.last().unwrap(), "flag");
    }

    #[test]
    fn parallelism_defaults_are_auto() {
        let (_dir, config) = temp_config();
        assert_eq!(config.get("feature_parallelism", "config", ""), "0");
        assert_eq!(config.get("tshark_max_concurrency", "config", ""), "0");
    }

    #[test]
    fn maintenance_upload_grace_secs_defaults_and_parsing() {
        let (dir, mut config) = temp_config();
        assert_eq!(
            config.get("maintenance_upload_grace_secs", "config", ""),
            "600"
        );
        assert_eq!(config.maintenance_upload_grace_secs(), 600);
        config.set("maintenance_upload_grace_secs", "120", "config");
        assert_eq!(config.maintenance_upload_grace_secs(), 120);
        config.set("maintenance_upload_grace_secs", "0", "config");
        assert_eq!(config.maintenance_upload_grace_secs(), 0);
        config.set("maintenance_upload_grace_secs", "not-a-number", "config");
        assert_eq!(config.maintenance_upload_grace_secs(), 600);
        config.set("maintenance_upload_grace_secs", "-5", "config");
        assert_eq!(config.maintenance_upload_grace_secs(), 0);
        config.set("maintenance_upload_grace_secs", "900", "config");
        assert!(config.save(), "{}", config.save_error);
        let reloaded = Config::new(Some(dir.path().join("config.ini")));
        assert_eq!(reloaded.load_error, "");
        assert_eq!(reloaded.maintenance_upload_grace_secs(), 900);

        let path = dir.path().join("grace.ini");
        fs::write(&path, "[config]\nmaintenance_upload_grace_secs = 45\n").unwrap();
        let parsed = Config::new(Some(path));
        assert_eq!(parsed.load_error, "");
        assert_eq!(parsed.maintenance_upload_grace_secs(), 45);
    }

    #[test]
    fn save_and_reload_roundtrip() {
        let (dir, mut config) = temp_config();
        config.set("port", "9000", "config");
        config.set("tls_keylog", "/tmp/keys.log", "paths");
        config.add_recent("/tmp/a.pcap");
        config.add_recent("/tmp/b.pcap");
        assert!(config.save(), "{}", config.save_error);
        let reloaded = Config::new(Some(dir.path().join("config.ini")));
        assert_eq!(reloaded.load_error, "");
        assert_eq!(reloaded.get("port", "config", ""), "9000");
        assert_eq!(reloaded.get("tls_keylog", "paths", ""), "/tmp/keys.log");
        assert_eq!(reloaded.recent_files(), vec!["/tmp/b.pcap", "/tmp/a.pcap"]);
        assert_eq!(reloaded.regmatch().len(), 95);
    }

    #[test]
    fn allowed_hosts_default_and_roundtrip() {
        let (dir, mut config) = temp_config();
        assert_eq!(config.get("allowed_hosts", "config", ""), "");
        config.set("allowed_hosts", "fnet.lan, 10.0.0.5:8765", "config");
        assert!(config.save(), "{}", config.save_error);
        let reloaded = Config::new(Some(dir.path().join("config.ini")));
        assert_eq!(reloaded.load_error, "");
        assert_eq!(
            reloaded.get("allowed_hosts", "config", ""),
            "fnet.lan, 10.0.0.5:8765"
        );
    }

    #[test]
    fn malformed_file_sets_load_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("broken.ini");
        fs::write(&path, "[config\nport = 1\n").unwrap();
        let config = Config::new(Some(path));
        assert!(config.load_error.starts_with("配置文件格式错误"));
    }

    #[test]
    fn clones_share_live_updates_and_reload() {
        let (dir, mut config) = temp_config();
        let clone = config.clone();
        let shared = Arc::new(config.clone());
        config.set("tshark", "/tmp/custom-tshark", "config");
        assert_eq!(clone.get("tshark", "config", ""), "/tmp/custom-tshark");
        assert_eq!(shared.get("tshark", "config", ""), "/tmp/custom-tshark");
        assert!(config.save());
        fs::write(
            dir.path().join("config.ini"),
            "[config]\ntshark = /tmp/reloaded-tshark\n",
        )
        .unwrap();
        assert_eq!(config.load(), "");
        assert_eq!(clone.get("tshark", "config", ""), "/tmp/reloaded-tshark");
        assert_eq!(shared.get("tshark", "config", ""), "/tmp/reloaded-tshark");
        assert_eq!(clone.get("port", "config", ""), "8765");
    }

    #[test]
    fn bool_parsing_matches_python() {
        let (_dir, mut config) = temp_config();
        for (raw, expected) in [("1", true), ("true", true), ("YES", true), ("on", true),
                                ("0", false), ("false", false), ("", false), ("no", false)] {
            config.set("tshark_cache", raw, "config");
            assert_eq!(config.get_bool("tshark_cache", "config", !expected), expected, "{}", raw);
        }
    }
}
