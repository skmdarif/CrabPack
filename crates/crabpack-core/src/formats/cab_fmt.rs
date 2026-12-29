use crate::error::{CrabError, CrabResult};
use crate::formats::{
    check_cancel, collect_source_items, count_entries, emit_progress, prepare_extract_target,
    search_stream_for_query, should_include_entry, stream_copy_with_progress,
};
use crate::security::ResourceGovernor;
use crate::types::{
    ArchiveEntry, ArchiveFormat, ArchiveInfo, CancelToken, CompressionLevel, CreateOptions,
    ExtractOptions, ProgressCallback, SearchMatch, SearchOptions, TestReport,
};
use cab::{Cabinet, CabinetBuilder, CompressionType};
use std::fs::File;
use std::io::{BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

fn comp_label(ct: CompressionType) -> &'static str {
    match ct {
        CompressionType::None => "CAB Store",
        CompressionType::MsZip => "CAB MSZIP",
        CompressionType::Quantum(_, _) => "CAB Quantum",
        CompressionType::Lzx(_) => "CAB LZX",
    }
}

pub fn inspect_and_list(path: &Path) -> CrabResult<(ArchiveInfo, Vec<ArchiveEntry>)> {
    let file_size = std::fs::metadata(path)?.len();
    let cabinet = Cabinet::new(BufReader::new(File::open(path)?))
        .map_err(|e| CrabError::Format(format!("CAB open error: {e}")))?;

    let mut entries = Vec::new();
    for folder in cabinet.folder_entries() {
        let method = comp_label(folder.compression_type()).to_string();
        for f in folder.file_entries() {
            let norm = f.name().replace('\\', "/");
            entries.push(ArchiveEntry {
                index: entries.len(),
                path: norm,
                is_dir: false,
                is_symlink: false,
                size: f.uncompressed_size() as u64,
                packed_size: None,
                crc32: None,
                modified_unix: None,
                method: method.clone(),
                encrypted: false,
                solid: folder.file_entries().len() > 1,
            });
        }
    }

    let (file_count, dir_count, unpacked_total, _) = count_entries(&entries);
    let info = ArchiveInfo {
        format: ArchiveFormat::Cab,
        file_size,
        unpacked_total,
        packed_total: file_size,
        file_count,
        dir_count,
        is_solid: cabinet.folder_entries().any(|f| f.file_entries().len() > 1),
        is_encrypted: false,
        has_recovery: false,
        is_multivolume: false,
        sfx_offset: None,
        comment: None,
        notes: vec!["Pure-Rust Microsoft Cabinet (Store / MSZIP / LZX)".into()],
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
    let mut cabinet = Cabinet::new(BufReader::with_capacity(
        gov.io_buffer_bytes,
        File::open(archive_path)?,
    ))
    .map_err(|e| CrabError::Format(format!("CAB open error: {e}")))?;

    let mut all_names: Vec<(String, u64)> = Vec::new();
    for folder in cabinet.folder_entries() {
        for f in folder.file_entries() {
            all_names.push((f.name().to_string(), f.uncompressed_size() as u64));
        }
    }
    let total = all_names.len();
    let bytes_total: u64 = all_names.iter().map(|(_, s)| *s).sum();
    let mut bytes_done = 0u64;
    let mut extracted = 0usize;
    let mut buf = vec![0u8; gov.io_buffer_bytes];

    for (idx, (raw_name, size)) in all_names.into_iter().enumerate() {
        check_cancel(cancel)?;
        let norm = raw_name.replace('\\', "/");
        if !should_include_entry(&norm, opts.selected_entries.as_deref()) {
            continue;
        }
        if let Some(limit) = opts.max_total_bytes
            && bytes_done.saturating_add(size) > limit
        {
            return Err(CrabError::ResourceLimit(format!(
                "extraction exceeds limit of {limit} bytes"
            )));
        }

        let Some(target) =
            prepare_extract_target(dest_dir, &norm, opts.full_paths, opts.overwrite)?
        else {
            continue;
        };
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let mut reader = cabinet
            .read_file(&raw_name)
            .map_err(|e| CrabError::Format(format!("CAB read '{raw_name}': {e}")))?;
        let mut out = BufWriter::with_capacity(gov.io_buffer_bytes, File::create(&target)?);
        let base_done = bytes_done;
        let copied = stream_copy_with_progress(&mut reader, &mut out, &mut buf, cancel, |chunk| {
            emit_progress(
                progress,
                "Extracting CAB",
                &norm,
                idx,
                total,
                base_done.saturating_add(chunk),
                bytes_total,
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
    let items: Vec<_> = collect_source_items(inputs, opts)?
        .into_iter()
        .filter(|i| !i.is_dir)
        .collect();
    let total = items.len();
    let bytes_total: u64 = items.iter().map(|i| i.size).sum();

    let comp = if opts.level == CompressionLevel::Store {
        CompressionType::None
    } else {
        CompressionType::MsZip
    };

    let mut builder = CabinetBuilder::new();
    {
        let folder = builder.add_folder(comp);
        for item in &items {
            folder.add_file(&item.archive_path);
        }
    }

    let out_file = BufWriter::with_capacity(gov.io_buffer_bytes, File::create(output_path)?);
    let mut writer = builder
        .build(out_file)
        .map_err(|e| CrabError::Format(format!("CAB build: {e}")))?;

    let mut idx = 0usize;
    let mut bytes_done = 0u64;
    let mut buf = vec![0u8; gov.io_buffer_bytes];

    while let Some(mut entry_writer) = writer
        .next_file()
        .map_err(|e| CrabError::Format(format!("CAB next_file: {e}")))?
    {
        check_cancel(cancel)?;
        let item = &items[idx];
        let mut src = BufReader::with_capacity(gov.io_buffer_bytes, File::open(&item.disk_path)?);
        let base_done = bytes_done;
        let copied =
            stream_copy_with_progress(&mut src, &mut entry_writer, &mut buf, cancel, |chunk| {
                emit_progress(
                    progress,
                    "Compressing CAB",
                    &item.archive_path,
                    idx,
                    total,
                    base_done.saturating_add(chunk),
                    bytes_total,
                    start,
                );
            })?;
        bytes_done = bytes_done.saturating_add(copied);
        idx += 1;
    }

    let mut finished = writer
        .finish()
        .map_err(|e| CrabError::Format(format!("CAB finish: {e}")))?;
    finished.flush()?;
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
    progress: Option<&ProgressCallback>,
    cancel: Option<&CancelToken>,
) -> CrabResult<TestReport> {
    let start = Instant::now();
    let mut cabinet = Cabinet::new(BufReader::new(File::open(archive_path)?))
        .map_err(|e| CrabError::Format(format!("CAB open error: {e}")))?;

    let names: Vec<(String, u64)> = cabinet
        .folder_entries()
        .flat_map(|fld| {
            fld.file_entries()
                .map(|f| (f.name().to_string(), f.uncompressed_size() as u64))
                .collect::<Vec<_>>()
        })
        .collect();
    let total = names.len();
    let bytes_total: u64 = names.iter().map(|(_, s)| *s).sum();
    let mut bytes_done = 0u64;
    let mut verified = 0usize;
    let mut failed = Vec::new();
    let mut sink = std::io::sink();
    let mut buf = vec![0u8; 64 * 1024];

    for (idx, (name, _)) in names.into_iter().enumerate() {
        check_cancel(cancel)?;
        match cabinet.read_file(&name) {
            Ok(mut r) => {
                let base_done = bytes_done;
                match stream_copy_with_progress(&mut r, &mut sink, &mut buf, cancel, |chunk| {
                    emit_progress(
                        progress,
                        "Testing CAB",
                        &name,
                        idx,
                        total,
                        base_done.saturating_add(chunk),
                        bytes_total,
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
    let mut cabinet = Cabinet::new(BufReader::new(File::open(archive_path)?))
        .map_err(|e| CrabError::Format(format!("CAB open error: {e}")))?;

    let names: Vec<String> = cabinet
        .folder_entries()
        .flat_map(|fld| fld.file_entries().map(|f| f.name().to_string()).collect::<Vec<_>>())
        .collect();

    let mut matches = Vec::new();
    for name in names {
        check_cancel(cancel)?;
        if matches.len() >= opts.max_matches {
            break;
        }
        if let Ok(mut r) = cabinet.read_file(&name) {
            search_stream_for_query(&name.replace('\\', "/"), &mut r, opts, &gov, cancel, &mut matches)?;
        }
    }
    Ok(matches)
}
