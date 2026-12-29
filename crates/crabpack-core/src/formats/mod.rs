pub mod ar_fmt;
pub mod cab_fmt;
pub mod cpk_fmt;
pub mod iso_fmt;
pub mod lha_fmt;
pub mod rar5_decode;
pub mod rar_fmt;
pub mod sevenz_fmt;
pub mod tar_fmt;
pub mod zip_fmt;

use crate::error::{CrabError, CrabResult};
use crate::order::solid_order_key;
use crate::security::{ResourceGovernor, resolve_safe_destination, sanitize_archive_path};
use crate::types::{
    ArchiveEntry, ArchiveFormat, CancelToken, CreateOptions, OverwritePolicy, ProgressCallback,
    ProgressUpdate, SearchMatch, SearchOptions,
};
use globset::{Glob, GlobSet, GlobSetBuilder};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;
use walkdir::WalkDir;

#[derive(Debug, Clone)]
pub struct SourceItem {
    pub disk_path: PathBuf,
    pub archive_path: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified_unix: Option<i64>,
}

pub fn read_file_header(path: &Path) -> CrabResult<Vec<u8>> {
    let mut f = File::open(path)?;
    let mut buf = vec![0u8; 512];
    let n = f.read(&mut buf)?;
    buf.truncate(n);
    Ok(buf)
}

pub fn detect_archive_format(path: &Path) -> CrabResult<ArchiveFormat> {
    let hdr = read_file_header(path)?;
    let fmt = ArchiveFormat::detect(path, &hdr);
    if fmt == ArchiveFormat::RarSfx {
        if rar_fmt::find_rar_signature(path)?.is_some() {
            return Ok(ArchiveFormat::RarSfx);
        }
        if sevenz_fmt::find_7z_sfx_offset(path)?.is_some() {
            return Ok(ArchiveFormat::SevenZ);
        }
        if cpk_fmt::find_cpk_sfx_offset(path)?.is_some() {
            return Ok(ArchiveFormat::Cpk);
        }
        if zip_fmt::has_zip_eocd(path)? {
            return Ok(ArchiveFormat::Zip);
        }
        return Ok(ArchiveFormat::Unknown);
    }
    if fmt == ArchiveFormat::Unknown
        && let Ok(mut f) = File::open(path)
        && f.metadata().map(|m| m.len() >= 17 * 2048).unwrap_or(false)
    {
        use std::io::{Seek, SeekFrom};
        if f.seek(SeekFrom::Start(16 * 2048 + 1)).is_ok() {
            let mut cd = [0u8; 5];
            if f.read_exact(&mut cd).is_ok() && &cd == b"CD001" {
                return Ok(ArchiveFormat::Iso);
            }
        }
    }
    Ok(fmt)
}

pub fn emit_progress(
    cb: Option<&ProgressCallback>,
    stage: &str,
    item: &str,
    items_done: usize,
    items_total: usize,
    bytes_done: u64,
    bytes_total: u64,
    start: Instant,
) {
    if let Some(cb) = cb {
        let elapsed_secs = start.elapsed().as_secs_f64();
        let speed_bps = bytes_done as f64 / elapsed_secs.max(0.001);
        let eta_secs = if bytes_total > 0 && bytes_done > 0 {
            if bytes_done >= bytes_total {
                Some(0.0)
            } else if speed_bps > 1.0 {
                Some((bytes_total - bytes_done) as f64 / speed_bps)
            } else {
                None
            }
        } else {
            None
        };
        cb(ProgressUpdate {
            stage: stage.to_string(),
            current_item: item.to_string(),
            items_done,
            items_total,
            bytes_done,
            bytes_total,
            speed_bps,
            elapsed_secs,
            eta_secs,
        });
    }
}

pub fn check_cancel(cancel: Option<&CancelToken>) -> CrabResult<()> {
    if let Some(c) = cancel
        && c.is_cancelled()
    {
        return Err(CrabError::Cancelled);
    }
    Ok(())
}

pub fn build_exclude_set(patterns: &[String]) -> CrabResult<Option<GlobSet>> {
    if patterns.is_empty() {
        return Ok(None);
    }
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        let glob = Glob::new(pat)
            .map_err(|e| CrabError::Format(format!("invalid exclude glob '{pat}': {e}")))?;
        builder.add(glob);
    }
    builder
        .build()
        .map(Some)
        .map_err(|e| CrabError::Format(format!("glob build failed: {e}")))
}

pub fn collect_source_items(inputs: &[PathBuf], opts: &CreateOptions) -> CrabResult<Vec<SourceItem>> {
    let excludes = build_exclude_set(&opts.exclude_patterns)?;
    let mut items = Vec::new();
    let mut seen = HashSet::new();

    for input in inputs {
        if !input.exists() {
            return Err(CrabError::Io(io::Error::new(
                io::ErrorKind::NotFound,
                format!("input path not found: {}", input.display()),
            )));
        }
        let base_parent = input.parent().unwrap_or_else(|| Path::new(""));
        if input.is_file() {
            let rel = input
                .file_name()
                .map(|n| n.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|| "file".to_string());
            if excludes.as_ref().is_some_and(|g| g.is_match(&rel)) {
                continue;
            }
            if seen.insert(rel.clone()) {
                let meta = fs::metadata(input)?;
                items.push(SourceItem {
                    disk_path: input.clone(),
                    archive_path: rel,
                    is_dir: false,
                    size: meta.len(),
                    modified_unix: meta_modified_unix(&meta),
                });
            }
        } else {
            for entry in WalkDir::new(input).follow_links(false) {
                let entry = entry.map_err(|e| CrabError::Io(io::Error::other(e.to_string())))?;
                let path = entry.path();
                let rel_path = path.strip_prefix(base_parent).unwrap_or(path);
                let rel_str = rel_path.to_string_lossy().replace('\\', "/");
                if rel_str.is_empty() {
                    continue;
                }
                if excludes.as_ref().is_some_and(|g| g.is_match(&rel_str)) {
                    continue;
                }
                let meta = fs::symlink_metadata(path)?;
                let is_dir = meta.is_dir();
                let norm = if is_dir && !rel_str.ends_with('/') {
                    format!("{rel_str}/")
                } else {
                    rel_str
                };
                if seen.insert(norm.clone()) {
                    items.push(SourceItem {
                        disk_path: path.to_path_buf(),
                        archive_path: norm,
                        is_dir,
                        size: if is_dir { 0 } else { meta.len() },
                        modified_unix: meta_modified_unix(&meta),
                    });
                }
            }
        }
    }

    if opts.smart_order && opts.solid {
        items.sort_by(|a, b| {
            // Directories first, then RarFiles.lst-style extension priority.
            match (a.is_dir, b.is_dir) {
                (true, false) => std::cmp::Ordering::Less,
                (false, true) => std::cmp::Ordering::Greater,
                (true, true) => a.archive_path.cmp(&b.archive_path),
                (false, false) => solid_order_key(&a.archive_path).cmp(&solid_order_key(&b.archive_path)),
            }
        });
    }
    Ok(items)
}

pub fn meta_modified_unix(meta: &fs::Metadata) -> Option<i64> {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
}

pub fn should_include_entry(entry_path: &str, selected: Option<&[String]>) -> bool {
    let Some(sel) = selected else {
        return true;
    };
    if sel.is_empty() {
        return true;
    }
    let norm = entry_path.trim_end_matches('/');
    sel.iter().any(|s| {
        let s_norm = s.trim_end_matches('/');
        norm == s_norm || norm.starts_with(&format!("{s_norm}/"))
    })
}

/// Computes target extraction path respecting `full_paths`, Zip-Slip sanitization,
/// symlink containment, and `OverwritePolicy`.
pub fn prepare_extract_target(
    dest_root: &Path,
    entry_path: &str,
    full_paths: bool,
    overwrite: OverwritePolicy,
) -> CrabResult<Option<PathBuf>> {
    let sanitized = sanitize_archive_path(entry_path)?;
    let rel = if full_paths {
        sanitized
    } else {
        let name = sanitized
            .file_name()
            .ok_or_else(|| CrabError::InvalidPath(entry_path.to_string()))?;
        PathBuf::from(name)
    };
    let target = resolve_safe_destination(dest_root, &rel)?;

    if target.exists() {
        if target.is_dir() {
            // Matching WinRAR 7.30 item 9: replace empty directory when extracting a file over it.
            if fs::remove_dir(&target).is_err() && overwrite == OverwritePolicy::Skip {
                return Ok(None);
            }
        }
        match overwrite {
            OverwritePolicy::Overwrite => Ok(Some(target)),
            OverwritePolicy::Skip => Ok(None),
            OverwritePolicy::Rename => Ok(Some(unique_renamed_path(&target))),
        }
    } else {
        Ok(Some(target))
    }
}

fn unique_renamed_path(path: &Path) -> PathBuf {
    let parent = path.parent().unwrap_or_else(|| Path::new(""));
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
    let ext = path.extension().and_then(|e| e.to_str());
    for i in 1..10_000 {
        let name = match ext {
            Some(e) => format!("{stem} ({i}).{e}"),
            None => format!("{stem} ({i})"),
        };
        let candidate = parent.join(name);
        if !candidate.exists() {
            return candidate;
        }
    }
    path.to_path_buf()
}

pub fn stream_copy_with_cancel<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    buf: &mut [u8],
    cancel: Option<&CancelToken>,
) -> CrabResult<u64> {
    stream_copy_with_progress(reader, writer, buf, cancel, |_| {})
}

pub fn stream_copy_with_progress<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    buf: &mut [u8],
    cancel: Option<&CancelToken>,
    mut on_chunk: impl FnMut(u64),
) -> CrabResult<u64> {
    let mut total = 0u64;
    let mut last_notify = 0u64;
    loop {
        check_cancel(cancel)?;
        let n = reader.read(buf)?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n])?;
        total += n as u64;
        if total - last_notify >= 65_536 {
            last_notify = total;
            on_chunk(total);
        }
    }
    if total > last_notify {
        on_chunk(total);
    }
    Ok(total)
}

/// Reader wrapper that tracks bytes read and invokes a callback every ~64 KiB.
pub struct ProgressReader<R, F> {
    inner: R,
    read_bytes: u64,
    last_notify: u64,
    on_bytes: F,
}

impl<R: Read, F: FnMut(u64)> ProgressReader<R, F> {
    pub fn new(inner: R, on_bytes: F) -> Self {
        Self {
            inner,
            read_bytes: 0,
            last_notify: 0,
            on_bytes,
        }
    }
}

impl<R: Read, F: FnMut(u64)> Read for ProgressReader<R, F> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.read_bytes += n as u64;
            if self.read_bytes - self.last_notify >= 65_536 {
                self.last_notify = self.read_bytes;
                (self.on_bytes)(self.read_bytes);
            }
        } else if self.read_bytes > self.last_notify {
            self.last_notify = self.read_bytes;
            (self.on_bytes)(self.read_bytes);
        }
        Ok(n)
    }
}

pub fn search_stream_for_query<R: Read>(
    entry_path: &str,
    reader: &mut R,
    opts: &SearchOptions,
    gov: &ResourceGovernor,
    cancel: Option<&CancelToken>,
    out_matches: &mut Vec<SearchMatch>,
) -> CrabResult<()> {
    let needle = if opts.hex_mode {
        decode_hex_query(&opts.query)?
    } else if opts.case_sensitive {
        opts.query.as_bytes().to_vec()
    } else {
        opts.query.to_ascii_lowercase().into_bytes()
    };
    if needle.is_empty() {
        return Ok(());
    }

    let mut chunk = vec![0u8; gov.io_buffer_bytes];
    let mut carry: Vec<u8> = Vec::new();
    let mut base_offset = 0u64;

    loop {
        check_cancel(cancel)?;
        if out_matches.len() >= opts.max_matches {
            break;
        }
        let n = reader.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        let mut window = Vec::with_capacity(carry.len() + n);
        window.extend_from_slice(&carry);
        window.extend_from_slice(&chunk[..n]);

        let hay: Vec<u8> = if !opts.hex_mode && !opts.case_sensitive {
            window.iter().map(|b| b.to_ascii_lowercase()).collect()
        } else {
            window.clone()
        };

        let mut pos = 0usize;
        while let Some(found) = find_subslice(&hay[pos..], &needle) {
            let idx = pos + found;
            let abs_off = base_offset.saturating_sub(carry.len() as u64) + idx as u64;
            let start = idx.saturating_sub(24);
            let end = (idx + needle.len() + 24).min(window.len());
            let preview = if opts.hex_mode {
                window[start..end]
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            } else {
                String::from_utf8_lossy(&window[start..end])
                    .replace(['\r', '\n', '\t'], " ")
            };
            out_matches.push(SearchMatch {
                entry_path: entry_path.to_string(),
                offset: abs_off,
                preview,
            });
            if out_matches.len() >= opts.max_matches {
                break;
            }
            pos = idx + needle.len().max(1);
        }

        let keep = needle.len().saturating_sub(1).min(window.len());
        carry = window[window.len() - keep..].to_vec();
        base_offset += n as u64;
    }

    Ok(())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn decode_hex_query(s: &str) -> CrabResult<Vec<u8>> {
    let cleaned: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.len() % 2 != 0 {
        return Err(CrabError::Format("hex query must have an even number of digits".into()));
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    for i in (0..cleaned.len()).step_by(2) {
        let byte = u8::from_str_radix(&cleaned[i..i + 2], 16)
            .map_err(|_| CrabError::Format(format!("invalid hex byte '{}'", &cleaned[i..i + 2])))?;
        out.push(byte);
    }
    Ok(out)
}

pub fn count_entries(entries: &[ArchiveEntry]) -> (usize, usize, u64, u64) {
    let mut files = 0usize;
    let mut dirs = 0usize;
    let mut unpacked = 0u64;
    let mut packed = 0u64;
    for e in entries {
        if e.is_dir {
            dirs += 1;
        } else {
            files += 1;
            unpacked = unpacked.saturating_add(e.size);
            packed = packed.saturating_add(e.packed_size.unwrap_or(0));
        }
    }
    (files, dirs, unpacked, packed)
}
