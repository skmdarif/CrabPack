use crate::error::{CrabError, CrabResult};
use crate::formats::{
    check_cancel, collect_source_items, count_entries, emit_progress, prepare_extract_target,
    search_stream_for_query, should_include_entry, stream_copy_with_progress,
};
use crate::security::ResourceGovernor;
use crate::types::{
    ArchiveEntry, ArchiveFormat, ArchiveInfo, CancelToken, CreateOptions, ExtractOptions,
    ProgressCallback, SearchMatch, SearchOptions, TestReport,
};
use chrono::{DateTime as ChronoDt, Datelike, Timelike, Utc};
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;
use zip::write::SimpleFileOptions;
use zip::{AesMode, CompressionMethod, ZipArchive, ZipWriter};

/// Checks the tail of a file for a ZIP End-of-Central-Directory record (`PK\x05\x06`),
/// enabling detection of self-extracting ZIP installers (`.exe`).
pub fn has_zip_eocd(path: &Path) -> CrabResult<bool> {
    let mut f = File::open(path)?;
    let len = f.metadata()?.len();
    let tail_len = len.min(66 * 1024) as usize;
    if tail_len < 22 {
        return Ok(false);
    }
    f.seek(SeekFrom::Start(len - tail_len as u64))?;
    let mut buf = vec![0u8; tail_len];
    f.read_exact(&mut buf)?;
    Ok(buf.windows(4).any(|w| w == b"PK\x05\x06"))
}

pub fn inspect_and_list(path: &Path) -> CrabResult<(ArchiveInfo, Vec<ArchiveEntry>)> {
    let file_size = std::fs::metadata(path)?.len();
    let file = File::open(path)?;
    let mut archive = ZipArchive::new(BufReader::new(file))
        .map_err(|e| CrabError::Format(format!("ZIP open error: {e}")))?;

    let comment_bytes = archive.comment();
    let comment = if comment_bytes.is_empty() {
        None
    } else {
        Some(String::from_utf8_lossy(comment_bytes).to_string())
    };

    let mut entries = Vec::with_capacity(archive.len());
    let mut any_encrypted = false;

    for i in 0..archive.len() {
        let f = archive
            .by_index_raw(i)
            .map_err(|e| CrabError::Format(format!("ZIP entry {i} error: {e}")))?;
        let encrypted = f.encrypted();
        any_encrypted |= encrypted;
        let modified_unix = f.last_modified().and_then(|dt| {
            ChronoDt::from_timestamp(0, 0)?;
            chrono::NaiveDate::from_ymd_opt(dt.year() as i32, dt.month() as u32, dt.day() as u32)
                .and_then(|d| d.and_hms_opt(dt.hour() as u32, dt.minute() as u32, dt.second() as u32))
                .map(|ndt| ndt.and_utc().timestamp())
        });
        let name = f
            .name()
            .map(|s| s.into_owned())
            .unwrap_or_else(|_| String::from_utf8_lossy(f.name_raw()).into_owned());

        entries.push(ArchiveEntry {
            index: i,
            path: name,
            is_dir: f.is_dir(),
            is_symlink: f.is_symlink(),
            size: f.size(),
            packed_size: Some(f.compressed_size()),
            crc32: Some(f.crc32()),
            modified_unix,
            method: format!("{:?}", f.compression()),
            encrypted,
            solid: false,
        });
    }

    let (file_count, dir_count, unpacked_total, packed_total) = count_entries(&entries);
    let info = ArchiveInfo {
        format: ArchiveFormat::Zip,
        file_size,
        unpacked_total,
        packed_total,
        file_count,
        dir_count,
        is_solid: false,
        is_encrypted: any_encrypted,
        has_recovery: false,
        is_multivolume: false,
        sfx_offset: None,
        comment,
        notes: vec!["Pure-Rust ZIP (zlib-rs SIMD deflate + AES-256)".into()],
    };
    Ok((info, entries))
}

pub fn extract(
    archive_path: &Path,
    dest_dir: &Path,
    opts: &ExtractOptions,
    progress: Option<&ProgressCallback>,
    cancel: Option<&CancelToken>,
) -> CrabResult<usize> {
    let start = Instant::now();
    let gov = ResourceGovernor::detect(opts.eco_mode, None);
    let file = File::open(archive_path)?;
    let mut archive = ZipArchive::new(BufReader::with_capacity(gov.io_buffer_bytes, file))
        .map_err(|e| CrabError::Format(format!("ZIP open error: {e}")))?;

    let total = archive.len();
    let bytes_total: u64 = (0..total)
        .filter_map(|i| archive.by_index_raw(i).ok().map(|f| f.size()))
        .sum();
    let mut bytes_done = 0u64;
    let mut extracted = 0usize;
    let mut buf = vec![0u8; gov.io_buffer_bytes];

    for i in 0..total {
        check_cancel(cancel)?;
        let (name, is_dir, entry_size, encrypted) = {
            let raw = archive
                .by_index_raw(i)
                .map_err(|e| CrabError::Format(format!("ZIP entry {i}: {e}")))?;
            let n = raw
                .name()
                .map(|s| s.into_owned())
                .unwrap_or_else(|_| String::from_utf8_lossy(raw.name_raw()).into_owned());
            (n, raw.is_dir(), raw.size(), raw.encrypted())
        };

        if !should_include_entry(&name, opts.selected_entries.as_deref()) {
            continue;
        }
        if let Some(limit) = opts.max_total_bytes
            && bytes_done.saturating_add(entry_size) > limit
        {
            return Err(CrabError::ResourceLimit(format!(
                "extraction exceeds limit of {limit} bytes"
            )));
        }

        emit_progress(progress, "Extracting", &name, i, total, bytes_done, bytes_total, start);

        if is_dir {
            if opts.full_paths
                && let Some(target) =
                    prepare_extract_target(dest_dir, &name, true, opts.overwrite)?
            {
                std::fs::create_dir_all(target)?;
            }
            continue;
        }

        let Some(target) = prepare_extract_target(dest_dir, &name, opts.full_paths, opts.overwrite)?
        else {
            continue;
        };
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let mut zf = if encrypted {
            let pw = opts
                .password
                .as_deref()
                .ok_or_else(|| CrabError::Encrypted(format!("password required for '{name}'")))?;
            archive
                .by_index_decrypt(i, pw.as_bytes())
                .map_err(|e| CrabError::Encrypted(format!("decrypt '{name}' failed: {e}")))?
        } else {
            archive
                .by_index(i)
                .map_err(|e| CrabError::Format(format!("read '{name}': {e}")))?
        };

        let mut out = BufWriter::with_capacity(gov.io_buffer_bytes, File::create(&target)?);
        let base_done = bytes_done;
        let res = stream_copy_with_progress(&mut zf, &mut out, &mut buf, cancel, |chunk_done| {
            emit_progress(
                progress,
                "Extracting",
                &name,
                i,
                total,
                base_done.saturating_add(chunk_done),
                bytes_total,
                start,
            );
        });
        match res {
            Ok(written) => {
                out.flush()?;
                bytes_done = bytes_done.saturating_add(written);
                extracted += 1;
            }
            Err(e) => {
                drop(out);
                if !opts.keep_broken {
                    let _ = std::fs::remove_file(&target);
                }
                return Err(e);
            }
        }
    }

    emit_progress(
        progress,
        "Done",
        "",
        total,
        total,
        bytes_done,
        bytes_total,
        start,
    );
    Ok(extracted)
}

pub fn create(
    inputs: &[PathBuf],
    output_path: &Path,
    opts: &CreateOptions,
    progress: Option<&ProgressCallback>,
    cancel: Option<&CancelToken>,
) -> CrabResult<()> {
    let start = Instant::now();
    let gov = ResourceGovernor::detect(opts.eco_mode, opts.threads);
    let items = collect_source_items(inputs, opts)?;
    let total = items.len();
    let bytes_total: u64 = items.iter().map(|i| i.size).sum();

    let file = File::create(output_path)?;
    let mut writer = ZipWriter::new(BufWriter::with_capacity(gov.io_buffer_bytes, file));
    if let Some(cmt) = &opts.comment {
        writer
            .set_comment(cmt.as_str())
            .map_err(|e| CrabError::Format(format!("ZIP set_comment: {e}")))?;
    }

    let method = match opts.level {
        crate::types::CompressionLevel::Store => CompressionMethod::Stored,
        crate::types::CompressionLevel::Ultra => CompressionMethod::Lzma,
        _ => CompressionMethod::Deflated,
    };

    let mut base_opt = SimpleFileOptions::default().compression_method(method);
    if method == CompressionMethod::Deflated {
        base_opt = base_opt.compression_level(Some(opts.level.zip_level()));
    }
    if let Some(pw) = opts.password.as_deref().filter(|p| !p.is_empty()) {
        base_opt = base_opt.with_aes_encryption(AesMode::Aes256, pw);
    }

    let mut bytes_done = 0u64;
    let mut buf = vec![0u8; gov.io_buffer_bytes];

    for (idx, item) in items.iter().enumerate() {
        check_cancel(cancel)?;
        emit_progress(
            progress,
            "Compressing",
            &item.archive_path,
            idx,
            total,
            bytes_done,
            bytes_total,
            start,
        );

        let mut opt = base_opt.large_file(item.size >= 0xFFFF_FFFE);
        if let Some(ts) = item.modified_unix
            && let Some(cdt) = ChronoDt::<Utc>::from_timestamp(ts, 0)
            && let Ok(zdt) = zip::DateTime::from_date_and_time(
                cdt.year().clamp(1980, 2107) as u16,
                cdt.month() as u8,
                cdt.day() as u8,
                cdt.hour() as u8,
                cdt.minute() as u8,
                cdt.second() as u8,
            )
        {
            opt = opt.last_modified_time(zdt);
        }

        if item.is_dir {
            writer
                .add_directory(&item.archive_path, opt)
                .map_err(|e| CrabError::Format(format!("ZIP add_directory: {e}")))?;
        } else {
            writer
                .start_file(&item.archive_path, opt)
                .map_err(|e| CrabError::Format(format!("ZIP start_file: {e}")))?;
            let mut src = BufReader::with_capacity(gov.io_buffer_bytes, File::open(&item.disk_path)?);
            let base_done = bytes_done;
            let copied = stream_copy_with_progress(&mut src, &mut writer, &mut buf, cancel, |chunk_done| {
                emit_progress(
                    progress,
                    "Compressing",
                    &item.archive_path,
                    idx,
                    total,
                    base_done.saturating_add(chunk_done),
                    bytes_total,
                    start,
                );
            })?;
            bytes_done = bytes_done.saturating_add(copied);
        }
    }

    writer
        .finish()
        .map_err(|e| CrabError::Format(format!("ZIP finish: {e}")))?;
    emit_progress(
        progress,
        "Done",
        "",
        total,
        total,
        bytes_done,
        bytes_total,
        start,
    );
    Ok(())
}

pub fn test(
    archive_path: &Path,
    password: Option<&str>,
    progress: Option<&ProgressCallback>,
    cancel: Option<&CancelToken>,
) -> CrabResult<TestReport> {
    let start = Instant::now();
    let gov = ResourceGovernor::detect(false, None);
    let file = File::open(archive_path)?;
    let mut archive = ZipArchive::new(BufReader::with_capacity(gov.io_buffer_bytes, file))
        .map_err(|e| CrabError::Format(format!("ZIP open error: {e}")))?;

    let total = archive.len();
    let bytes_total: u64 = (0..total)
        .filter_map(|i| archive.by_index_raw(i).ok().map(|f| f.size()))
        .sum();
    let mut bytes_done = 0u64;
    let mut verified = 0usize;
    let mut failed = Vec::new();
    let mut sink = std::io::sink();
    let mut buf = vec![0u8; gov.io_buffer_bytes];

    for i in 0..total {
        check_cancel(cancel)?;
        let (name, encrypted) = match archive.by_index_raw(i) {
            Ok(raw) => {
                let n = raw
                    .name()
                    .map(|s| s.into_owned())
                    .unwrap_or_else(|_| String::from_utf8_lossy(raw.name_raw()).into_owned());
                (n, raw.encrypted())
            }
            Err(e) => {
                failed.push((format!("entry#{i}"), e.to_string()));
                continue;
            }
        };
        emit_progress(progress, "Testing", &name, i, total, bytes_done, bytes_total, start);

        let open_res = if encrypted {
            match password {
                Some(pw) => archive.by_index_decrypt(i, pw.as_bytes()),
                None => {
                    failed.push((name, "encrypted entry requires password".into()));
                    continue;
                }
            }
        } else {
            archive.by_index(i)
        };

        match open_res {
            Ok(mut zf) => {
                let base_done = bytes_done;
                match stream_copy_with_progress(&mut zf, &mut sink, &mut buf, cancel, |chunk_done| {
                    emit_progress(
                        progress,
                        "Testing",
                        &name,
                        i,
                        total,
                        base_done.saturating_add(chunk_done),
                        bytes_total,
                        start,
                    );
                }) {
                    Ok(written) => {
                        bytes_done = bytes_done.saturating_add(written);
                        verified += 1;
                    }
                    Err(CrabError::Cancelled) => return Err(CrabError::Cancelled),
                    Err(e) => failed.push((name, e.to_string())),
                }
            }
            Err(e) => failed.push((name, e.to_string())),
        }
    }

    Ok(TestReport {
        total_entries: total,
        verified_entries: verified,
        failed_entries: failed,
        elapsed_ms: start.elapsed().as_millis(),
    })
}

pub fn search(
    archive_path: &Path,
    opts: &SearchOptions,
    cancel: Option<&CancelToken>,
) -> CrabResult<Vec<SearchMatch>> {
    let gov = ResourceGovernor::detect(false, None);
    let file = File::open(archive_path)?;
    let mut archive = ZipArchive::new(BufReader::with_capacity(gov.io_buffer_bytes, file))
        .map_err(|e| CrabError::Format(format!("ZIP open error: {e}")))?;

    let mut matches = Vec::new();
    for i in 0..archive.len() {
        check_cancel(cancel)?;
        if matches.len() >= opts.max_matches {
            break;
        }
        let (name, is_dir, encrypted) = {
            let raw = archive
                .by_index_raw(i)
                .map_err(|e| CrabError::Format(e.to_string()))?;
            let n = raw
                .name()
                .map(|s| s.into_owned())
                .unwrap_or_else(|_| String::from_utf8_lossy(raw.name_raw()).into_owned());
            (n, raw.is_dir(), raw.encrypted())
        };
        if is_dir {
            continue;
        }
        let mut zf = if encrypted {
            let Some(pw) = opts.password.as_deref() else { continue };
            match archive.by_index_decrypt(i, pw.as_bytes()) {
                Ok(f) => f,
                Err(_) => continue,
            }
        } else {
            archive
                .by_index(i)
                .map_err(|e| CrabError::Format(e.to_string()))?
        };
        search_stream_for_query(&name, &mut zf, opts, &gov, cancel, &mut matches)?;
    }
    Ok(matches)
}
