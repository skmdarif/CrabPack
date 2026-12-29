use crate::error::{CrabError, CrabResult};
use crate::formats::{
    check_cancel, count_entries, emit_progress, prepare_extract_target, search_stream_for_query,
    should_include_entry, stream_copy_with_progress,
};
use crate::security::ResourceGovernor;
use crate::types::{
    ArchiveEntry, ArchiveFormat, ArchiveInfo, CancelToken, ExtractOptions, ProgressCallback,
    SearchMatch, SearchOptions, TestReport,
};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;
use std::time::Instant;

pub fn inspect_and_list(path: &Path) -> CrabResult<(ArchiveInfo, Vec<ArchiveEntry>)> {
    let file_size = std::fs::metadata(path)?.len();
    let mut reader = delharc::parse_file(path)
        .map_err(|e| CrabError::Format(format!("LHA open error: {e}")))?;

    let mut entries = Vec::new();
    loop {
        let hdr = reader.header();
        let name = hdr.parse_pathname().to_string_lossy().replace('\\', "/");
        let is_dir = hdr.is_directory();
        let method = format!("{:?}", hdr.compression_method());
        entries.push(ArchiveEntry {
            index: entries.len(),
            path: name,
            is_dir,
            is_symlink: false,
            size: hdr.original_size,
            packed_size: Some(hdr.compressed_size),
            crc32: Some(hdr.file_crc as u32),
            modified_unix: None,
            method,
            encrypted: false,
            solid: false,
        });
        if !reader
            .seek_next_file()
            .map_err(|e| CrabError::Format(format!("LHA seek error: {e}")))?
        {
            break;
        }
    }

    let (file_count, dir_count, unpacked_total, packed_total) = count_entries(&entries);
    let info = ArchiveInfo {
        format: ArchiveFormat::Lha,
        file_size,
        unpacked_total,
        packed_total,
        file_count,
        dir_count,
        is_solid: false,
        is_encrypted: false,
        has_recovery: false,
        is_multivolume: false,
        sfx_offset: None,
        comment: None,
        notes: vec!["Pure-Rust LHA/LZH (lh0/lh1/lh4/lh5/lh6/lh7/lzs/lz5/pm1/pm2)".into()],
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
    let arc_size = std::fs::metadata(archive_path)?.len();
    let mut reader = delharc::parse_file(archive_path)
        .map_err(|e| CrabError::Format(format!("LHA open error: {e}")))?;

    let mut buf = vec![0u8; gov.io_buffer_bytes];
    let mut bytes_done = 0u64;
    let mut extracted = 0usize;
    let mut idx = 0usize;

    loop {
        check_cancel(cancel)?;
        let hdr = reader.header();
        let name = hdr.parse_pathname().to_string_lossy().replace('\\', "/");
        let is_dir = hdr.is_directory();
        let entry_size = hdr.original_size;

        if should_include_entry(&name, opts.selected_entries.as_deref()) {
            if let Some(limit) = opts.max_total_bytes
                && bytes_done.saturating_add(entry_size) > limit
            {
                return Err(CrabError::ResourceLimit(format!(
                    "extraction exceeds limit of {limit} bytes"
                )));
            }

            if is_dir {
                if opts.full_paths
                    && let Some(target) =
                        prepare_extract_target(dest_dir, &name, true, opts.overwrite)?
                {
                    std::fs::create_dir_all(target)?;
                }
            } else if reader.is_decoder_supported()
                && let Some(target) =
                    prepare_extract_target(dest_dir, &name, opts.full_paths, opts.overwrite)?
            {
                if let Some(parent) = target.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let mut out = BufWriter::with_capacity(gov.io_buffer_bytes, File::create(&target)?);
                let base_done = bytes_done;
                let copied =
                    stream_copy_with_progress(&mut reader, &mut out, &mut buf, cancel, |chunk| {
                        emit_progress(
                            progress,
                            "Extracting LHA",
                            &name,
                            idx,
                            0,
                            base_done.saturating_add(chunk),
                            arc_size.max(base_done.saturating_add(entry_size)),
                            start,
                        );
                    })?;
                out.flush()?;
                if !opts.keep_broken {
                    reader
                        .crc_check()
                        .map_err(|e| CrabError::Corrupt(format!("LHA CRC '{name}': {e}")))?;
                }
                bytes_done = bytes_done.saturating_add(copied);
                extracted += 1;
            }
        }

        idx += 1;
        if !reader
            .seek_next_file()
            .map_err(|e| CrabError::Format(format!("LHA seek error: {e}")))?
        {
            break;
        }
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

pub fn test(
    archive_path: &Path,
    progress: Option<&ProgressCallback>,
    cancel: Option<&CancelToken>,
) -> CrabResult<TestReport> {
    let start = Instant::now();
    let arc_size = std::fs::metadata(archive_path)?.len();
    let mut reader = delharc::parse_file(archive_path)
        .map_err(|e| CrabError::Format(format!("LHA open error: {e}")))?;

    let mut total = 0usize;
    let mut verified = 0usize;
    let mut bytes_done = 0u64;
    let mut failed = Vec::new();
    let mut sink = std::io::sink();
    let mut buf = vec![0u8; 64 * 1024];

    loop {
        check_cancel(cancel)?;
        let hdr = reader.header();
        let name = hdr.parse_pathname().to_string_lossy().replace('\\', "/");
        let is_dir = hdr.is_directory();
        let entry_size = hdr.original_size;
        total += 1;

        if is_dir {
            verified += 1;
        } else if reader.is_decoder_supported() {
            let base_done = bytes_done;
            match stream_copy_with_progress(&mut reader, &mut sink, &mut buf, cancel, |chunk| {
                emit_progress(
                    progress,
                    "Testing LHA",
                    &name,
                    total,
                    0,
                    base_done.saturating_add(chunk),
                    arc_size.max(base_done.saturating_add(entry_size)),
                    start,
                );
            }) {
                Ok(n) => {
                    bytes_done = bytes_done.saturating_add(n);
                    if let Err(e) = reader.crc_check() {
                        failed.push((name, e.to_string()));
                    } else {
                        verified += 1;
                    }
                }
                Err(CrabError::Cancelled) => return Err(CrabError::Cancelled),
                Err(e) => failed.push((name, e.to_string())),
            }
        } else {
            failed.push((name, "unsupported LHA compression method".into()));
        }

        if !reader
            .seek_next_file()
            .map_err(|e| CrabError::Format(format!("LHA seek error: {e}")))?
        {
            break;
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
    let mut reader = delharc::parse_file(archive_path)
        .map_err(|e| CrabError::Format(format!("LHA open error: {e}")))?;
    let mut matches = Vec::new();
    loop {
        check_cancel(cancel)?;
        if matches.len() >= opts.max_matches {
            break;
        }
        let name = reader
            .header()
            .parse_pathname()
            .to_string_lossy()
            .replace('\\', "/");
        let is_dir = reader.header().is_directory();
        if !is_dir && reader.is_decoder_supported() {
            search_stream_for_query(&name, &mut reader, opts, &gov, cancel, &mut matches)?;
        }
        if !reader
            .seek_next_file()
            .map_err(|e| CrabError::Format(format!("LHA seek error: {e}")))?
        {
            break;
        }
    }
    Ok(matches)
}
