use crate::error::{CrabError, CrabResult};
use crate::formats::{
    ProgressReader, check_cancel, collect_source_items, count_entries, emit_progress,
    prepare_extract_target, search_stream_for_query, should_include_entry,
    stream_copy_with_progress,
};
use crate::security::ResourceGovernor;
use crate::types::{
    ArchiveEntry, ArchiveFormat, ArchiveInfo, CancelToken, CreateOptions, ExtractOptions,
    ProgressCallback, SearchMatch, SearchOptions, TestReport,
};
use bzip2_rs::DecoderReader as Bz2Decoder;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use lz4_flex::frame::{FrameDecoder as Lz4Decoder, FrameEncoder as Lz4Encoder};
use lzma_rust2::{LzmaReader, XzOptions, XzReader, XzWriter};
use ruzstd::decoding::StreamingDecoder;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

fn is_single_stream(fmt: ArchiveFormat) -> bool {
    matches!(
        fmt,
        ArchiveFormat::Gz
            | ArchiveFormat::Bz2
            | ArchiveFormat::Xz
            | ArchiveFormat::Zst
            | ArchiveFormat::Lz4
            | ArchiveFormat::Lzma
    )
}

fn open_decompressed_stream(path: &Path, fmt: ArchiveFormat) -> CrabResult<Box<dyn Read>> {
    let f = BufReader::with_capacity(256 * 1024, File::open(path)?);
    match fmt {
        ArchiveFormat::Tar => Ok(Box::new(f)),
        ArchiveFormat::TarGz | ArchiveFormat::Gz => Ok(Box::new(GzDecoder::new(f))),
        ArchiveFormat::TarBz2 | ArchiveFormat::Bz2 => Ok(Box::new(Bz2Decoder::new(f))),
        ArchiveFormat::TarXz | ArchiveFormat::Xz => Ok(Box::new(XzReader::new(f, true))),
        ArchiveFormat::TarLzma | ArchiveFormat::Lzma => {
            let dec = LzmaReader::new_mem_limit(f, u32::MAX, None)
                .map_err(|e| CrabError::Format(format!("LZMA decode init: {e}")))?;
            Ok(Box::new(dec))
        }
        ArchiveFormat::TarZst | ArchiveFormat::Zst => {
            let dec = StreamingDecoder::new(f)
                .map_err(|e| CrabError::Format(format!("zstd decode init: {e}")))?;
            Ok(Box::new(dec))
        }
        ArchiveFormat::TarLz4 | ArchiveFormat::Lz4 => Ok(Box::new(Lz4Decoder::new(f))),
        _ => Err(CrabError::Unsupported(format!(
            "{} is not a TAR/stream format",
            fmt.display_name()
        ))),
    }
}

fn single_stream_name(path: &Path) -> String {
    path.file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("payload.bin")
        .to_string()
}

pub fn inspect_and_list(
    path: &Path,
    fmt: ArchiveFormat,
) -> CrabResult<(ArchiveInfo, Vec<ArchiveEntry>)> {
    let file_size = std::fs::metadata(path)?.len();
    let mut entries = Vec::new();

    if is_single_stream(fmt) {
        let mut reader = open_decompressed_stream(path, fmt)?;
        let mut total = 0u64;
        let mut buf = [0u8; 64 * 1024];
        let mut hasher = crc32fast::Hasher::new();
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            total += n as u64;
        }
        entries.push(ArchiveEntry {
            index: 0,
            path: single_stream_name(path),
            is_dir: false,
            is_symlink: false,
            size: total,
            packed_size: Some(file_size),
            crc32: Some(hasher.finalize()),
            modified_unix: None,
            method: fmt.display_name().to_string(),
            encrypted: false,
            solid: true,
        });
    } else {
        let stream = open_decompressed_stream(path, fmt)?;
        let mut ar = tar::Archive::new(stream);
        for (idx, item) in ar.entries()?.enumerate() {
            let entry = item?;
            let p = entry.path()?.to_string_lossy().replace('\\', "/");
            let hdr = entry.header();
            let is_dir = hdr.entry_type().is_dir();
            let is_symlink = hdr.entry_type().is_symlink() || hdr.entry_type().is_hard_link();
            let size = hdr.size().unwrap_or(0);
            let mtime = hdr.mtime().ok().map(|m| m as i64);
            entries.push(ArchiveEntry {
                index: idx,
                path: p,
                is_dir,
                is_symlink,
                size,
                packed_size: None,
                crc32: None,
                modified_unix: mtime,
                method: fmt.display_name().to_string(),
                encrypted: false,
                solid: fmt != ArchiveFormat::Tar,
            });
        }
    }

    let (file_count, dir_count, unpacked_total, _) = count_entries(&entries);
    let info = ArchiveInfo {
        format: fmt,
        file_size,
        unpacked_total,
        packed_total: file_size,
        file_count,
        dir_count,
        is_solid: fmt != ArchiveFormat::Tar,
        is_encrypted: false,
        has_recovery: false,
        is_multivolume: false,
        sfx_offset: None,
        comment: None,
        notes: vec![format!("Pure-Rust {} stream", fmt.display_name())],
    };
    Ok((info, entries))
}

pub fn extract(
    archive_path: &Path,
    dest_dir: &Path,
    fmt: ArchiveFormat,
    opts: &ExtractOptions,
    progress: Option<&ProgressCallback>,
    cancel: Option<&CancelToken>,
) -> CrabResult<usize> {
    let start = Instant::now();
    let gov = ResourceGovernor::detect(opts.eco_mode, None);
    let mut buf = vec![0u8; gov.io_buffer_bytes];
    let arc_size = std::fs::metadata(archive_path)?.len();
    let mut bytes_done = 0u64;
    let mut extracted = 0usize;

    if is_single_stream(fmt) {
        let name = single_stream_name(archive_path);
        let Some(target) = prepare_extract_target(dest_dir, &name, opts.full_paths, opts.overwrite)?
        else {
            return Ok(0);
        };
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut reader = open_decompressed_stream(archive_path, fmt)?;
        let mut out = BufWriter::with_capacity(gov.io_buffer_bytes, File::create(&target)?);
        let copied = stream_copy_with_progress(&mut reader, &mut out, &mut buf, cancel, |n| {
            emit_progress(progress, "Extracting", &name, 0, 1, n.min(arc_size), arc_size.max(n), start);
        })?;
        out.flush()?;
        emit_progress(progress, "Done", &name, 1, 1, copied, copied, start);
        return Ok(1);
    }

    let stream = open_decompressed_stream(archive_path, fmt)?;
    let mut ar = tar::Archive::new(stream);
    for (idx, item) in ar.entries()?.enumerate() {
        check_cancel(cancel)?;
        let mut entry = item?;
        let name = entry.path()?.to_string_lossy().replace('\\', "/");
        if !should_include_entry(&name, opts.selected_entries.as_deref()) {
            continue;
        }
        let hdr = entry.header();
        let entry_size = hdr.size().unwrap_or(0);
        if let Some(limit) = opts.max_total_bytes
            && bytes_done.saturating_add(entry_size) > limit
        {
            return Err(CrabError::ResourceLimit(format!(
                "extraction exceeds limit of {limit} bytes"
            )));
        }

        if hdr.entry_type().is_symlink() || hdr.entry_type().is_hard_link() {
            // Security: skip symlinks/hardlinks by default (WinRAR 7.30 item 15(d)/(e)).
            continue;
        }
        if hdr.entry_type().is_dir() {
            if opts.full_paths
                && let Some(target) =
                    prepare_extract_target(dest_dir, &name, true, opts.overwrite)?
            {
                std::fs::create_dir_all(target)?;
            }
            continue;
        }

        let Some(target) =
            prepare_extract_target(dest_dir, &name, opts.full_paths, opts.overwrite)?
        else {
            continue;
        };
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let mut out = BufWriter::with_capacity(gov.io_buffer_bytes, File::create(&target)?);
        let base_done = bytes_done;
        let total_hint = arc_size.max(base_done.saturating_add(entry_size));
        let copied = stream_copy_with_progress(&mut entry, &mut out, &mut buf, cancel, |chunk| {
            emit_progress(
                progress,
                "Extracting",
                &name,
                idx,
                0,
                base_done.saturating_add(chunk),
                total_hint,
                start,
            );
        })?;
        out.flush()?;
        bytes_done = bytes_done.saturating_add(copied);
        extracted += 1;
    }

    emit_progress(
        progress,
        "Done",
        "",
        extracted,
        extracted,
        bytes_done,
        bytes_done,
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
    let out_file = BufWriter::with_capacity(gov.io_buffer_bytes, File::create(output_path)?);

    let mut bytes_done = 0u64;

    match opts.format {
        ArchiveFormat::Tar => {
            let mut builder = tar::Builder::new(out_file);
            append_tar_items(&mut builder, &items, total, bytes_total, &mut bytes_done, progress, cancel, start)?;
            builder.finish()?;
        }
        ArchiveFormat::TarGz => {
            let level = Compression::new(opts.level.zip_level().clamp(0, 9) as u32);
            let gz = GzEncoder::new(out_file, level);
            let mut builder = tar::Builder::new(gz);
            append_tar_items(&mut builder, &items, total, bytes_total, &mut bytes_done, progress, cancel, start)?;
            let gz = builder.into_inner()?;
            gz.finish()?;
        }
        ArchiveFormat::TarXz => {
            let xz_opts = XzOptions::with_preset(opts.level.lzma_preset());
            let xz = XzWriter::new(out_file, xz_opts)
                .map_err(|e| CrabError::Format(format!("XZ init: {e}")))?;
            let mut builder = tar::Builder::new(xz);
            append_tar_items(&mut builder, &items, total, bytes_total, &mut bytes_done, progress, cancel, start)?;
            let xz = builder.into_inner()?;
            xz.finish()
                .map_err(|e| CrabError::Format(format!("XZ finish: {e}")))?;
        }
        ArchiveFormat::TarLz4 => {
            let lz4 = Lz4Encoder::new(out_file);
            let mut builder = tar::Builder::new(lz4);
            append_tar_items(&mut builder, &items, total, bytes_total, &mut bytes_done, progress, cancel, start)?;
            let lz4 = builder.into_inner()?;
            lz4.finish()
                .map_err(|e| CrabError::Format(format!("LZ4 finish: {e}")))?;
        }
        _ => {
            return Err(CrabError::Unsupported(format!(
                "creating {} is not supported",
                opts.format.display_name()
            )));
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
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn append_tar_items<W: Write>(
    builder: &mut tar::Builder<W>,
    items: &[crate::formats::SourceItem],
    total: usize,
    bytes_total: u64,
    bytes_done: &mut u64,
    progress: Option<&ProgressCallback>,
    cancel: Option<&CancelToken>,
    start: Instant,
) -> CrabResult<()> {
    for (idx, item) in items.iter().enumerate() {
        check_cancel(cancel)?;
        emit_progress(
            progress,
            "Compressing",
            &item.archive_path,
            idx,
            total,
            *bytes_done,
            bytes_total,
            start,
        );
        let rel = item.archive_path.trim_end_matches('/');
        if item.is_dir {
            builder.append_dir(rel, &item.disk_path)?;
        } else {
            let f = File::open(&item.disk_path)?;
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(item.size);
            hdr.set_mode(0o644);
            if let Some(ts) = item.modified_unix {
                hdr.set_mtime(ts.max(0) as u64);
            }
            hdr.set_cksum();
            let base_done = *bytes_done;
            let name = item.archive_path.clone();
            let mut reader = ProgressReader::new(f, |chunk| {
                emit_progress(
                    progress,
                    "Compressing",
                    &name,
                    idx,
                    total,
                    base_done.saturating_add(chunk),
                    bytes_total,
                    start,
                );
            });
            builder.append_data(&mut hdr, rel, &mut reader)?;
            *bytes_done = bytes_done.saturating_add(item.size);
        }
    }
    Ok(())
}

pub fn test(
    archive_path: &Path,
    fmt: ArchiveFormat,
    progress: Option<&ProgressCallback>,
    cancel: Option<&CancelToken>,
) -> CrabResult<TestReport> {
    let start = Instant::now();
    let arc_size = std::fs::metadata(archive_path)?.len();
    let mut buf = vec![0u8; 64 * 1024];
    let mut sink = std::io::sink();

    if is_single_stream(fmt) {
        let mut reader = open_decompressed_stream(archive_path, fmt)?;
        stream_copy_with_progress(&mut reader, &mut sink, &mut buf, cancel, |n| {
            emit_progress(progress, "Testing", "stream", 0, 1, n.min(arc_size), arc_size.max(n), start);
        })?;
        return Ok(TestReport {
            total_entries: 1,
            verified_entries: 1,
            failed_entries: Vec::new(),
            elapsed_ms: start.elapsed().as_millis(),
        });
    }

    let stream = open_decompressed_stream(archive_path, fmt)?;
    let mut ar = tar::Archive::new(stream);
    let mut total = 0usize;
    let mut verified = 0usize;
    let mut bytes_done = 0u64;
    let mut failed = Vec::new();

    for item in ar.entries()? {
        check_cancel(cancel)?;
        total += 1;
        match item {
            Ok(mut entry) => {
                let name = entry
                    .path()
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_else(|_| format!("entry#{total}"));
                let base_done = bytes_done;
                let total_hint = arc_size.max(base_done.saturating_add(entry.header().size().unwrap_or(0)));
                match stream_copy_with_progress(&mut entry, &mut sink, &mut buf, cancel, |chunk| {
                    emit_progress(
                        progress,
                        "Testing",
                        &name,
                        total,
                        0,
                        base_done.saturating_add(chunk),
                        total_hint,
                        start,
                    );
                }) {
                    Ok(n) => {
                        bytes_done = bytes_done.saturating_add(n);
                        verified += 1;
                    }
                    Err(CrabError::Cancelled) => return Err(CrabError::Cancelled),
                    Err(e) => failed.push((name, e.to_string())),
                }
            }
            Err(e) => failed.push((format!("entry#{total}"), e.to_string())),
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
    fmt: ArchiveFormat,
    opts: &SearchOptions,
    cancel: Option<&CancelToken>,
) -> CrabResult<Vec<SearchMatch>> {
    let gov = ResourceGovernor::detect(false, None);
    let mut matches = Vec::new();
    if is_single_stream(fmt) {
        let mut reader = open_decompressed_stream(archive_path, fmt)?;
        search_stream_for_query(
            &single_stream_name(archive_path),
            &mut reader,
            opts,
            &gov,
            cancel,
            &mut matches,
        )?;
        return Ok(matches);
    }

    let stream = open_decompressed_stream(archive_path, fmt)?;
    let mut ar = tar::Archive::new(stream);
    for item in ar.entries()? {
        check_cancel(cancel)?;
        if matches.len() >= opts.max_matches {
            break;
        }
        let mut entry = item?;
        if entry.header().entry_type().is_dir() {
            continue;
        }
        let name = entry.path()?.to_string_lossy().replace('\\', "/");
        search_stream_for_query(&name, &mut entry, opts, &gov, cancel, &mut matches)?;
    }
    Ok(matches)
}
