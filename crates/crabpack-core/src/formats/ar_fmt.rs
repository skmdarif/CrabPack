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
use std::io::{BufReader, BufWriter, Write};
use std::path::Path;
use std::time::Instant;

pub fn inspect_and_list(path: &Path) -> CrabResult<(ArchiveInfo, Vec<ArchiveEntry>)> {
    let file_size = std::fs::metadata(path)?.len();
    let mut ar = ar::Archive::new(BufReader::new(File::open(path)?));
    let mut entries = Vec::new();

    while let Some(item) = ar.next_entry() {
        let entry = item?;
        let hdr = entry.header();
        let name = String::from_utf8_lossy(hdr.identifier()).to_string();
        entries.push(ArchiveEntry {
            index: entries.len(),
            path: name,
            is_dir: false,
            is_symlink: false,
            size: hdr.size(),
            packed_size: Some(hdr.size()),
            crc32: None,
            modified_unix: Some(hdr.mtime() as i64),
            method: "AR Store".into(),
            encrypted: false,
            solid: false,
        });
    }

    let (file_count, dir_count, unpacked_total, _) = count_entries(&entries);
    let info = ArchiveInfo {
        format: ArchiveFormat::Ar,
        file_size,
        unpacked_total,
        packed_total: unpacked_total,
        file_count,
        dir_count,
        is_solid: false,
        is_encrypted: false,
        has_recovery: false,
        is_multivolume: false,
        sfx_offset: None,
        comment: None,
        notes: vec!["Pure-Rust Unix ar / Debian .deb archive".into()],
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
    let mut ar = ar::Archive::new(BufReader::with_capacity(
        gov.io_buffer_bytes,
        File::open(archive_path)?,
    ));

    let mut buf = vec![0u8; gov.io_buffer_bytes];
    let mut bytes_done = 0u64;
    let mut extracted = 0usize;
    let mut idx = 0usize;

    while let Some(item) = ar.next_entry() {
        check_cancel(cancel)?;
        let mut entry = item?;
        let name = String::from_utf8_lossy(entry.header().identifier()).to_string();
        let entry_size = entry.header().size();

        if should_include_entry(&name, opts.selected_entries.as_deref()) {
            if let Some(limit) = opts.max_total_bytes
                && bytes_done.saturating_add(entry_size) > limit
            {
                return Err(CrabError::ResourceLimit(format!(
                    "extraction exceeds limit of {limit} bytes"
                )));
            }
            if let Some(target) =
                prepare_extract_target(dest_dir, &name, opts.full_paths, opts.overwrite)?
            {
                if let Some(parent) = target.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let mut out = BufWriter::with_capacity(gov.io_buffer_bytes, File::create(&target)?);
                let base_done = bytes_done;
                let copied =
                    stream_copy_with_progress(&mut entry, &mut out, &mut buf, cancel, |chunk| {
                        emit_progress(
                            progress,
                            "Extracting AR",
                            &name,
                            idx,
                            0,
                            base_done.saturating_add(chunk),
                            arc_size,
                            start,
                        );
                    })?;
                out.flush()?;
                bytes_done = bytes_done.saturating_add(copied);
                extracted += 1;
            }
        }
        idx += 1;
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
    let mut ar = ar::Archive::new(BufReader::new(File::open(archive_path)?));
    let mut total = 0usize;
    let mut verified = 0usize;
    let mut bytes_done = 0u64;
    let mut failed = Vec::new();
    let mut sink = std::io::sink();
    let mut buf = vec![0u8; 64 * 1024];

    while let Some(item) = ar.next_entry() {
        check_cancel(cancel)?;
        total += 1;
        match item {
            Ok(mut entry) => {
                let name = String::from_utf8_lossy(entry.header().identifier()).to_string();
                let base_done = bytes_done;
                match stream_copy_with_progress(&mut entry, &mut sink, &mut buf, cancel, |chunk| {
                    emit_progress(
                        progress,
                        "Testing AR",
                        &name,
                        total,
                        0,
                        base_done.saturating_add(chunk),
                        arc_size,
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
    opts: &SearchOptions,
    cancel: Option<&CancelToken>,
) -> CrabResult<Vec<SearchMatch>> {
    let gov = ResourceGovernor::detect(false, None);
    let mut ar = ar::Archive::new(BufReader::new(File::open(archive_path)?));
    let mut matches = Vec::new();
    while let Some(item) = ar.next_entry() {
        check_cancel(cancel)?;
        if matches.len() >= opts.max_matches {
            break;
        }
        let mut entry = item?;
        let name = String::from_utf8_lossy(entry.header().identifier()).to_string();
        search_stream_for_query(&name, &mut entry, opts, &gov, cancel, &mut matches)?;
    }
    Ok(matches)
}
