use crate::error::{CrabError, CrabResult};
use std::path::{Component, Path, PathBuf};
use sysinfo::{MemoryRefreshKind, RefreshKind, System};

const RESERVED_WIN_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Validates and normalizes an archive member path against Zip-Slip, drive letters,
/// UNC prefixes, and Windows reserved device names.
pub fn sanitize_archive_path(raw: &str) -> CrabResult<PathBuf> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(CrabError::InvalidPath(raw.to_string()));
    }
    let normalized = raw.replace('\\', "/");
    let mut clean = PathBuf::new();

    for part in normalized.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err(CrabError::InvalidPath(format!(
                "path traversal component '..' in '{raw}'"
            )));
        }
        if part.contains(':') {
            return Err(CrabError::InvalidPath(format!(
                "drive or stream separator ':' in '{raw}'"
            )));
        }
        let stem = part.split('.').next().unwrap_or(part).to_ascii_uppercase();
        if RESERVED_WIN_NAMES.contains(&stem.as_str()) {
            return Err(CrabError::InvalidPath(format!(
                "reserved Windows device name in '{raw}'"
            )));
        }
        if part
            .chars()
            .any(|c| matches!(c, '<' | '>' | '"' | '|' | '?' | '*'))
        {
            return Err(CrabError::InvalidPath(format!(
                "illegal filename character in '{raw}'"
            )));
        }
        clean.push(part);
    }

    if clean.as_os_str().is_empty() {
        return Err(CrabError::InvalidPath(raw.to_string()));
    }
    for comp in clean.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(CrabError::InvalidPath(raw.to_string()));
        }
    }
    Ok(clean)
}

/// Ensures `dest_root / rel` stays contained inside `dest_root` even if symlinks or
/// junctions exist on disk (defense-in-depth inspired by WinRAR 7.30 security fixes).
pub fn resolve_safe_destination(dest_root: &Path, rel: &Path) -> CrabResult<PathBuf> {
    std::fs::create_dir_all(dest_root)?;
    let canon_root = std::fs::canonicalize(dest_root)?;
    let mut cur = canon_root.clone();

    let parts: Vec<_> = rel.components().collect();
    for (idx, comp) in parts.iter().enumerate() {
        let Component::Normal(seg) = comp else {
            return Err(CrabError::InvalidPath(rel.display().to_string()));
        };
        cur.push(seg);
        if let Ok(meta) = std::fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                if idx + 1 < parts.len() {
                    return Err(CrabError::InvalidPath(format!(
                        "destination traverses symlink at '{}'",
                        cur.display()
                    )));
                }
                // Remove existing symlink before overwriting, matching WinRAR 7.30 item 15(e).
                let _ = std::fs::remove_file(&cur);
            } else if idx + 1 < parts.len() {
                let canon_sub = std::fs::canonicalize(&cur)?;
                if !canon_sub.starts_with(&canon_root) {
                    return Err(CrabError::InvalidPath(format!(
                        "destination escaped root via '{}'",
                        cur.display()
                    )));
                }
            }
        }
    }

    Ok(cur)
}

/// Adaptive CPU & memory budget tuned for both low-spec PCs and high-core workstations.
#[derive(Debug, Clone, Copy)]
pub struct ResourceGovernor {
    pub total_ram_mb: u64,
    pub avail_ram_mb: u64,
    pub logical_cpus: usize,
    pub eco_mode: bool,
    pub max_threads: usize,
    pub io_buffer_bytes: usize,
    pub solid_chunk_bytes: usize,
    pub lzma_dict_bytes: u32,
}

impl ResourceGovernor {
    pub fn detect(force_eco: bool, thread_override: Option<usize>) -> Self {
        let (total_ram_mb, avail_ram_mb) = match System::new_with_specifics(
            RefreshKind::nothing().with_memory(MemoryRefreshKind::everything()),
        ) {
            Ok(mut sys) => {
                sys.refresh_memory();
                (
                    sys.total_memory() / (1024 * 1024),
                    sys.available_memory() / (1024 * 1024),
                )
            }
            Err(_) => (4096, 2048),
        };
        let logical_cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2);

        let auto_eco = total_ram_mb > 0 && (total_ram_mb <= 4096 || avail_ram_mb <= 1536 || logical_cpus <= 2);
        let eco_mode = force_eco || auto_eco;

        let max_threads = match thread_override {
            Some(t) => t.clamp(1, logical_cpus.max(1)),
            None if eco_mode => (logical_cpus / 2).max(1).min(2),
            None => logical_cpus.clamp(1, 16),
        };

        let (io_buffer_bytes, solid_chunk_bytes, lzma_dict_bytes) = if eco_mode {
            (64 * 1024, 512 * 1024, 4 * 1024 * 1024)
        } else if total_ram_mb >= 16384 {
            (512 * 1024, 4 * 1024 * 1024, 32 * 1024 * 1024)
        } else {
            (256 * 1024, 2 * 1024 * 1024, 16 * 1024 * 1024)
        };

        Self {
            total_ram_mb,
            avail_ram_mb,
            logical_cpus,
            eco_mode,
            max_threads,
            io_buffer_bytes,
            solid_chunk_bytes,
            lzma_dict_bytes,
        }
    }
}
