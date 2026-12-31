//! Filesystem layout of Fnet (XDG aware on Linux, AppData on Windows).
//!
//! Mirrors ``fnet/paths.py``: static data lives in the shipped asset tree,
//! mutable data (logs, user configuration, cache) goes to a per-user
//! directory following the native conventions of the host system.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

pub fn is_windows() -> bool {
    cfg!(target_os = "windows")
}

pub fn is_macos() -> bool {
    cfg!(target_os = "macos")
}

pub fn is_linux() -> bool {
    cfg!(target_os = "linux")
}

pub fn home_dir() -> PathBuf {
    if is_windows() {
        if let Some(profile) = env::var_os("USERPROFILE") {
            if !profile.is_empty() {
                return PathBuf::from(profile);
            }
        }
        if let (Some(drive), Some(path)) = (env::var_os("HOMEDRIVE"), env::var_os("HOMEPATH")) {
            let mut out = PathBuf::from(drive);
            out.push(path);
            return out;
        }
    }
    env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Expand a leading ``~`` or ``~/`` the way Python's ``Path.expanduser`` does.
pub fn expanduser(value: &str) -> PathBuf {
    if value == "~" {
        return home_dir();
    }
    if let Some(rest) = value.strip_prefix("~/").or_else(|| value.strip_prefix("~\\")) {
        return home_dir().join(rest);
    }
    PathBuf::from(value)
}

fn env_path(name: &str) -> Option<PathBuf> {
    env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn xdg(name: &str, fallback: PathBuf) -> PathBuf {
    env_path(name).unwrap_or(fallback)
}

fn compile_time_repo_root() -> PathBuf {
    // <repo>/rust/crates/fnet-core -> <repo>
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..")
        .canonicalize()
        .unwrap_or_else(|_| Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..").join(".."))
}

/// Directory holding the shipped read-only assets (word lists, default config).
///
/// ``FNET_ASSETS`` wins; otherwise we look next to the executable, then walk
/// up looking for ``assets`` / ``rust/assets``, then fall back to the
/// compile-time checkout location.
pub fn assets_dir() -> PathBuf {
    if let Some(explicit) = env_path("FNET_ASSETS") {
        return expanduser(&explicit.to_string_lossy());
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            let direct = dir.join("assets");
            if direct.join("config.ini").is_file() {
                return direct;
            }
            let mut cursor = Some(dir);
            for _ in 0..6 {
                let Some(current) = cursor else { break };
                let candidate = current.join("assets");
                if candidate.join("config.ini").is_file() {
                    return candidate;
                }
                let candidate2 = current.join("rust").join("assets");
                if candidate2.join("config.ini").is_file() {
                    return candidate2;
                }
                cursor = current.parent();
            }
        }
    }
    if let Ok(cwd) = env::current_dir() {
        for candidate in [cwd.join("rust").join("assets"), cwd.join("assets")] {
            if candidate.join("config.ini").is_file() {
                return candidate;
            }
        }
    }
    let repo_assets = compile_time_repo_root().join("rust").join("assets");
    if repo_assets.is_dir() {
        return repo_assets;
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            return dir.join("assets");
        }
    }
    repo_assets
}

/// Repository / installation root (parent of ``rust/assets`` or ``assets``).
pub fn project_root() -> PathBuf {
    let assets = assets_dir();
    if assets.file_name().map(|n| n == "assets").unwrap_or(false) {
        if let Some(parent) = assets.parent() {
            if parent.file_name().map(|n| n == "rust").unwrap_or(false) {
                if let Some(root) = parent.parent() {
                    return root.to_path_buf();
                }
            }
            return parent.to_path_buf();
        }
    }
    let compile_root = compile_time_repo_root();
    if compile_root.join("rust").is_dir() {
        return compile_root;
    }
    assets.parent().map(Path::to_path_buf).unwrap_or(assets)
}

pub fn user_dir() -> PathBuf {
    if let Some(home) = env_path("FNET_HOME") {
        return expanduser(&home.to_string_lossy());
    }
    if is_windows() {
        return env_path("APPDATA")
            .unwrap_or_else(home_dir)
            .join("Fnet");
    }
    if is_macos() {
        return home_dir()
            .join("Library")
            .join("Application Support")
            .join("Fnet");
    }
    xdg("XDG_CONFIG_HOME", home_dir().join(".config")).join("fnet")
}

pub fn log_dir() -> PathBuf {
    if env_path("FNET_HOME").is_some() {
        return user_dir().join("logs");
    }
    if is_windows() || is_macos() {
        return user_dir().join("logs");
    }
    xdg("XDG_STATE_HOME", home_dir().join(".local").join("state"))
        .join("fnet")
        .join("logs")
}

pub fn cache_dir() -> PathBuf {
    if env_path("FNET_HOME").is_some() {
        return user_dir().join("cache");
    }
    if is_windows() || is_macos() {
        return user_dir().join("cache");
    }
    xdg("XDG_CACHE_HOME", home_dir().join(".cache")).join("fnet")
}

/// Optional directory holding portable helper binaries (tshark, foremost...).
pub fn tools_dir() -> PathBuf {
    match env_path("FNET_TOOLS") {
        Some(value) => expanduser(&value.to_string_lossy()),
        None => project_root().join("tools"),
    }
}

pub fn default_config() -> PathBuf {
    assets_dir().join("config.ini")
}

pub fn user_config() -> PathBuf {
    user_dir().join("config.ini")
}

pub fn wordlist_dir() -> PathBuf {
    assets_dir().join("wordlists")
}

pub fn default_wordlist() -> PathBuf {
    wordlist_dir().join("top25000.txt")
}

pub fn ensure_dirs() -> std::io::Result<()> {
    for path in [user_dir(), log_dir(), cache_dir()] {
        fs::create_dir_all(path)?;
    }
    Ok(())
}

/// Return a path inside the shipped asset tree.
pub fn resource(parts: &[&str]) -> PathBuf {
    let mut out = assets_dir();
    for part in parts {
        out.push(part);
    }
    out
}

/// Resolve a word list reference against the asset tree.
///
/// Accepts absolute paths, paths relative to the project root (the historical
/// ``assests/top25000.txt`` style) and bare file names.
pub fn wordlist(name_or_path: Option<&str>) -> Option<PathBuf> {
    let raw = name_or_path.unwrap_or("").trim();
    if raw.is_empty() {
        let default = default_wordlist();
        return default.is_file().then_some(default);
    }
    let raw = raw.replace('\\', "/");
    let candidate = expanduser(&raw);
    if candidate.is_absolute() {
        return candidate.is_file().then_some(candidate);
    }
    for base in [project_root(), assets_dir(), wordlist_dir()] {
        let path = base.join(&raw);
        if path.is_file() {
            return Some(path);
        }
    }
    let file_name = Path::new(&raw).file_name()?;
    let path = wordlist_dir().join(file_name);
    path.is_file().then_some(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assets_tree_is_found() {
        let assets = assets_dir();
        assert!(assets.join("config.ini").is_file(), "{:?}", assets);
        assert!(default_config().is_file());
        assert_eq!(resource(&["config.ini"]), default_config());
        assert_eq!(default_wordlist(), wordlist_dir().join("top25000.txt"));
    }

    #[test]
    fn wordlist_resolution_accepts_bare_names() {
        // Only assert resolution logic; the wordlist itself may not be shipped.
        let resolved = wordlist(Some("wordlists/top25000.txt"));
        if default_wordlist().is_file() {
            assert!(resolved.is_some());
        }
        assert!(wordlist(Some("/definitely/not/here.txt")).is_none());
    }

    #[test]
    fn expanduser_handles_tilde() {
        let home = home_dir();
        assert_eq!(expanduser("~/x"), home.join("x"));
        assert_eq!(expanduser("~"), home);
        assert_eq!(expanduser("/abs/x"), PathBuf::from("/abs/x"));
    }
}
