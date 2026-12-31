//! HTTP object export and file analysis (``checkBox_32`` / ``http.export_files``).

use std::fs;
use std::path::{Path, PathBuf};

use fnet_core::context::FeatureContext;
use fnet_core::pcap::file_magic;

use crate::crypto::md5_hex;

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let is_dir = entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false);
        if is_dir {
            collect_files(&path, out);
        } else if entry.file_type().map(|kind| kind.is_file()).unwrap_or(false)
            || fs::metadata(&path).map(|meta| meta.is_file()).unwrap_or(false)
        {
            out.push(path);
        }
    }
}

fn posix_relative(path: &Path, base: &Path) -> String {
    let rel = path.strip_prefix(base).unwrap_or(path);
    rel.components()
        .map(|component| component.as_os_str().to_string_lossy().to_string())
        .collect::<Vec<_>>()
        .join("/")
}

pub fn export_files(ctx: &mut FeatureContext) {
    let outdir = ctx.output_dir.join("http_objects");
    ctx.report(&format!("导出 HTTP 对象到 {}", outdir.display()), "info");
    let prefilter_missing = match ctx.tshark.as_ref() {
        Some(tshark) => {
            if tshark.protocol_prefilter {
                let aliases: Vec<String> = ["http", "http2", "http3"]
                    .iter()
                    .map(|name| name.to_string())
                    .collect();
                match tshark.protocols(&ctx.pcap, Some(&ctx.cancel)) {
                    Some(present) => !aliases.iter().any(|name| present.contains(name)),
                    None => false,
                }
            } else {
                false
            }
        }
        None => false,
    };
    if prefilter_missing {
        let _ = fs::create_dir_all(&outdir);
        let aliases: Vec<String> = ["http", "http2", "http3"]
            .iter()
            .map(|name| name.to_string())
            .collect();
        ctx.report(
            &format!(
                "抓包中未出现 {} 协议，跳过对象导出",
                fnet_core::tshark::protocol_label(&aliases)
            ),
            "info",
        );
        ctx.report("没有可导出的 HTTP 对象", "warn");
        return;
    }
    let exported = match ctx.tshark.as_ref() {
        Some(tshark) => Some(tshark.export_objects(&ctx.pcap, "http", &outdir, Some(&ctx.cancel))),
        None => None,
    };
    let Some((code, out)) = exported else {
        ctx.report("该功能需要 tshark", "error");
        return;
    };
    if code != 0 && !outdir.exists() {
        ctx.report(&format!("导出 HTTP 对象失败: {}", out.trim()), "error");
        return;
    }
    let mut files: Vec<PathBuf> = Vec::new();
    collect_files(&outdir, &mut files);
    if files.is_empty() {
        ctx.report("没有可导出的 HTTP 对象", "warn");
        return;
    }
    ctx.report(&format!("导出 {} 个文件", files.len()), "good");
    let mut total: usize = 0;
    for (index, path) in files.iter().enumerate() {
        if index % 50 == 0 {
            ctx.set_progress((index as f64 / files.len() as f64 * 100.0) as i32);
            if ctx.check_cancel().is_err() {
                return;
            }
        }
        let data = fs::read(path).unwrap_or_default();
        total += data.len();
        let digest = md5_hex(&data);
        let magic = file_magic(path);
        let rel = path.strip_prefix(&outdir).unwrap_or(path);
        ctx.report(
            &format!(
                "{}  {} 字节  {}  md5={digest}",
                rel.display(),
                data.len(),
                magic
            ),
            "info",
        );
        ctx.add_finding(
            "file",
            &posix_relative(path, &outdir),
            "",
            &format!("{} 字节 · {} · md5={digest}", data.len(), magic),
            "info",
            None,
        );
    }
    ctx.report(
        &format!("合计 {total} 字节，{} 个文件", files.len()),
        "good",
    );
    ctx.set_progress(100);
}
