use crate::error::{CrabError, CrabResult};
use crate::formats::{
    ProgressReader, check_cancel, collect_source_items, count_entries, emit_progress,
    prepare_extract_target, search_stream_for_query, should_include_entry,
    stream_copy_with_progress,
};
use crate::security::ResourceGovernor;
use crate::types::{
    ArchiveEntry, ArchiveFormat, ArchiveInfo, CancelToken, CompressionLevel, CreateOptions,
    ExtractOptions, ProgressCallback, SearchMatch, SearchOptions, TestReport,
};
use sevenz_rust2::encoder_options::{AesEncoderOptions, Lzma2Options};
use sevenz_rust2::{
    Archive as SzArchive, ArchiveEntry as SzEntry, ArchiveReader, ArchiveWriter,
    EncoderConfiguration, EncoderMethod, NtTime, Password, SourceReader,
};
use std::fs::File;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const SEVENZ_SIG: &[u8; 6] = b"7z\xbc\xaf\x27\x1c";
const MAX_SFX_SCAN: usize = 4 * 1024 * 1024;

pub fn find_7z_sfx_offset(path: &Path) -> CrabResult<Option<u64>> {
    let mut f = File::open(path)?;
    let len = f.metadata()?.len();
    let scan_len = (len as usize).min(MAX_SFX_SCAN);
    let mut buf = vec![0u8; scan_len];
    f.read_exact(&mut buf)?;
    Ok(buf.windows(6).position(|w| w == SEVENZ_SIG).map(|p| p as u64))
}

struct OffsetFile {
    file: File,
    base: u64,
    pos: u64,
    len: u64,
}

impl OffsetFile {
    fn open(path: &Path, base: u64) -> CrabResult<Self> {
        let file = File::open(path)?;
        let total_len = file.metadata()?.len();
        let len = total_len.saturating_sub(base);
        let mut s = Self {
            file,
            base,
            pos: 0,
            len,
        };
        if base > 0 {
            s.file.seek(SeekFrom::Start(base))?;
        }
        Ok(s)
    }
}

impl Read for OffsetFile {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.file.read(buf)?;
        self.pos = self.pos.saturating_add(n as u64);
        Ok(n)
    }
}

impl Seek for OffsetFile {
    fn seek(&mut self, style: SeekFrom) -> std::io::Result<u64> {
        let target: i64 = match style {
            SeekFrom::Start(o) => o as i64,
            SeekFrom::Current(d) => self.pos as i64 + d,
            SeekFrom::End(d) => self.len as i64 + d,
        };
        if target < 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid seek before SFX payload start",
            ));
        }
        let abs = self.file.seek(SeekFrom::Start(self.base.saturating_add(target as u64)))?;
        self.pos = abs.saturating_sub(self.base);
        Ok(self.pos)
    }
}

fn open_7z_reader(
    path: &Path,
    pw: Password,
) -> std::result::Result<ArchiveReader<OffsetFile>, sevenz_rust2::Error> {
    let base = find_7z_sfx_offset(path)
        .ok()
        .flatten()
        .unwrap_or(0);
    let src = OffsetFile::open(path, base)
        .map_err(|e| sevenz_rust2::Error::Other(e.to_string().into()))?;
    ArchiveReader::new(src, pw)
}

fn nt_to_unix(nt: NtTime) -> Option<i64> {
    let st: SystemTime = nt.try_into().ok()?;
    st.duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs() as i64)
}

pub fn inspect_and_list(
    path: &Path,
    password: Option<&str>,
) -> CrabResult<(ArchiveInfo, Vec<ArchiveEntry>)> {
    let file_size = std::fs::metadata(path)?.len();
    let pw = password
        .filter(|p| !p.is_empty())
        .map(Password::from)
        .unwrap_or_else(Password::empty);

    let sfx_offset = find_7z_sfx_offset(path)?.filter(|&o| o > 0);
    let mut off_reader = OffsetFile::open(path, sfx_offset.unwrap_or(0))?;
    let archive = SzArchive::read(&mut off_reader, &pw).map_err(|e| {
        let msg = e.to_string();
        if msg.to_ascii_lowercase().contains("password") || msg.to_ascii_lowercase().contains("aes")
        {
            CrabError::Encrypted(msg)
        } else {
            CrabError::Format(format!("7z open error: {msg}"))
        }
    })?;

    let mut any_encrypted = false;
    let mut entries = Vec::with_capacity(archive.files.len());

    for (idx, f) in archive.files.iter().enumerate() {
        let enc = archive.is_file_encrypted(idx);
        any_encrypted |= enc;

        let method = archive
            .stream_map
            .file_block_index
            .get(idx)
            .and_then(|bi| *bi)
            .and_then(|bi| archive.blocks.get(bi))
            .and_then(|blk| blk.coders.last())
            .map(|c| format!("{:?}", c.encoder_method_id()))
            .unwrap_or_else(|| "7z".to_string());

        entries.push(ArchiveEntry {
            index: idx,
            path: f.name().to_string(),
            is_dir: f.is_directory(),
            is_symlink: false,
            size: f.size(),
            packed_size: if f.compressed_size > 0 {
                Some(f.compressed_size)
            } else {
                None
            },
            crc32: if f.has_crc { Some(f.crc as u32) } else { None },
            modified_unix: if f.has_last_modified_date {
                nt_to_unix(f.last_modified_date)
            } else {
                None
            },
            method,
            encrypted: enc,
            solid: archive.is_solid,
        });
    }

    let (file_count, dir_count, unpacked_total, _) = count_entries(&entries);
    let packed_total: u64 = archive.pack_sizes().iter().sum();

    let info = ArchiveInfo {
        format: ArchiveFormat::SevenZ,
        file_size,
        unpacked_total,
        packed_total: if packed_total > 0 {
            packed_total
        } else {
            file_size
        },
        file_count,
        dir_count,
        is_solid: archive.is_solid,
        is_encrypted: any_encrypted,
        has_recovery: false,
        is_multivolume: false,
        sfx_offset,
        comment: None,
        notes: vec!["Pure-Rust 7z (LZMA/LZMA2/BCJ/PPMd/Brotli/AES-256)".into()],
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
    let pw = opts
        .password
        .as_deref()
        .filter(|p| !p.is_empty())
        .map(Password::from)
        .unwrap_or_else(Password::empty);

    let mut reader = open_7z_reader(archive_path, pw)
        .map_err(|e| CrabError::Format(format!("7z open error: {e}")))?;

    let total = reader.archive().files.len();
    let bytes_total: u64 = reader.archive().files.iter().map(|f| f.size()).sum();
    let mut bytes_done = 0u64;
    let mut extracted = 0usize;
    let mut idx = 0usize;
    let mut buf = vec![0u8; gov.io_buffer_bytes];

    reader
        .for_each_entries(|entry, r| {
            if cancel.is_some_and(CancelToken::is_cancelled) {
                return Err(sevenz_rust2::Error::Other("cancelled".into()));
            }
            let name = entry.name().to_string();
            let cur_idx = idx;
            idx += 1;

            if !should_include_entry(&name, opts.selected_entries.as_deref()) {
                return Ok(true);
            }
            if let Some(limit) = opts.max_total_bytes
                && bytes_done.saturating_add(entry.size()) > limit
            {
                return Err(sevenz_rust2::Error::Other(
                    format!("extraction exceeds limit of {limit} bytes").into(),
                ));
            }

            emit_progress(
                progress,
                "Extracting",
                &name,
                cur_idx,
                total,
                bytes_done,
                bytes_total,
                start,
            );

            if entry.is_directory() {
                if opts.full_paths
                    && let Ok(Some(target)) =
                        prepare_extract_target(dest_dir, &name, true, opts.overwrite)
                {
                    std::fs::create_dir_all(target)?;
                }
                return Ok(true);
            }

            let target = match prepare_extract_target(dest_dir, &name, opts.full_paths, opts.overwrite)
            {
                Ok(Some(t)) => t,
                Ok(None) => return Ok(true),
                Err(e) => return Err(sevenz_rust2::Error::Other(e.to_string().into())),
            };
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent)?;
            }

            let mut out = BufWriter::with_capacity(gov.io_buffer_bytes, File::create(&target)?);
            let base_done = bytes_done;
            let res = stream_copy_with_progress(
                &mut &mut *r,
                &mut out,
                &mut buf,
                cancel,
                |chunk_done| {
                    emit_progress(
                        progress,
                        "Extracting",
                        &name,
                        cur_idx,
                        total,
                        base_done.saturating_add(chunk_done),
                        bytes_total,
                        start,
                    );
                },
            );
            match res {
                Ok(written) => {
                    out.flush()?;
                    bytes_done = bytes_done.saturating_add(written);
                    extracted += 1;
                    Ok(true)
                }
                Err(e) => {
                    drop(out);
                    if !opts.keep_broken {
                        let _ = std::fs::remove_file(&target);
                    }
                    Err(sevenz_rust2::Error::Other(e.to_string().into()))
                }
            }
        })
        .map_err(|e| {
            if cancel.is_some_and(CancelToken::is_cancelled) {
                CrabError::Cancelled
            } else {
                CrabError::Format(format!("7z extract error: {e}"))
            }
        })?;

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

fn is_executable_ext(path: &str) -> bool {
    matches!(
        Path::new(path)
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .as_deref(),
        Some("exe")
            | Some("dll")
            | Some("sys")
            | Some("sfx")
            | Some("drv")
            | Some("ocx")
            | Some("cpl")
            | Some("scr")
            | Some("efi")
            | Some("pyd")
            | Some("so")
            | Some("bin")
    )
}

fn target_dict_size(level: CompressionLevel, eco_mode: bool, total_ram_mb: u64) -> u32 {
    let mib = 1024 * 1024;
    let raw = match level {
        CompressionLevel::Store => 64 * 1024,
        CompressionLevel::Fastest => mib,
        CompressionLevel::Fast => 4 * mib,
        CompressionLevel::Normal => 16 * mib,
        CompressionLevel::Maximum => 32 * mib,
        CompressionLevel::Ultra => {
            if total_ram_mb >= 12288 {
                64 * mib
            } else {
                32 * mib
            }
        }
    };
    if eco_mode {
        raw.min(8 * mib)
    } else {
        raw
    }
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

    let mut writer = ArchiveWriter::create(output_path)
        .map_err(|e| CrabError::Format(format!("7z create error: {e}")))?;

    let shared_progress = Arc::new(AtomicU64::new(0));

    let mut methods = Vec::new();
    if let Some(pw) = opts.password.as_deref().filter(|p| !p.is_empty()) {
        methods.push(EncoderConfiguration::new(EncoderMethod::AES256_SHA256).with_options(
            sevenz_rust2::encoder_options::EncoderOptions::Aes(AesEncoderOptions::new(
                Password::from(pw),
            )),
        ));
        writer.set_encrypt_header(opts.encrypt_headers);
    }

    if opts.level == CompressionLevel::Store {
        methods.push(EncoderConfiguration::new(EncoderMethod::COPY));
    } else {
        let dict_size = target_dict_size(opts.level, opts.eco_mode, gov.total_ram_mb);
        let mt_chunk = (dict_size as u64 * 2).max(32 * 1024 * 1024);
        let mut lzma2 = Lzma2Options::from_level_mt(
            opts.level.lzma_preset(),
            gov.max_threads as u32,
            mt_chunk,
        );
        lzma2.set_dictionary_size(dict_size);
        lzma2.set_progress(shared_progress.clone());
        if let Some(c) = cancel {
            lzma2.set_cancellation(c.0.clone());
        }
        methods.push(
            EncoderConfiguration::new(EncoderMethod::LZMA2)
                .with_options(sevenz_rust2::encoder_options::EncoderOptions::Lzma2(lzma2)),
        );

        let has_exec = items.iter().any(|i| !i.is_dir && is_executable_ext(&i.archive_path));
        if has_exec {
            methods.push(EncoderConfiguration::new(EncoderMethod::BCJ_X86_FILTER));
        }
    }
    writer.set_content_methods(methods);

    emit_progress(progress, "Compressing (7z)", "", 0, total, 0, bytes_total, start);

    if opts.solid {
        let mut batch_entries = Vec::new();
        let mut batch_readers = Vec::new();
        let mut batch_bytes = 0u64;
        let mut queued_bytes = 0u64;
        let flush_limit = if opts.eco_mode {
            16 * 1024 * 1024
        } else if opts.level == CompressionLevel::Ultra {
            128 * 1024 * 1024
        } else {
            64 * 1024 * 1024
        };

        let flush_batch = |writer: &mut ArchiveWriter<File>,
                           entries: Vec<SzEntry>,
                           readers: Vec<SourceReader<File>>,
                           base_done: u64,
                           items_done: usize|
         -> CrabResult<()> {
            let stop_poll = Arc::new(AtomicBool::new(false));
            let stop_clone = stop_poll.clone();
            let prog_clone = shared_progress.clone();
            let cb_opt = progress.cloned();
            prog_clone.store(0, Ordering::Relaxed);

            std::thread::scope(|s| {
                let handle = s.spawn(move || {
                    while !stop_clone.load(Ordering::Relaxed) {
                        let p = prog_clone.load(Ordering::Relaxed);
                        emit_progress(
                            cb_opt.as_ref(),
                            "Compressing (Solid 7z)",
                            "Solid LZMA2 stream",
                            items_done,
                            total,
                            base_done.saturating_add(p).min(bytes_total),
                            bytes_total,
                            start,
                        );
                        std::thread::sleep(Duration::from_millis(45));
                    }
                });
                let res = writer
                    .push_archive_entries(entries, readers)
                    .map(|_| ())
                    .map_err(|e| CrabError::Format(format!("7z solid batch: {e}")));
                stop_poll.store(true, Ordering::Relaxed);
                let _ = handle.join();
                res
            })
        };

        let mut base_done = 0u64;
        for (idx, item) in items.iter().enumerate() {
            check_cancel(cancel)?;
            let entry = SzEntry::from_path(&item.disk_path, item.archive_path.clone());
            if item.is_dir {
                writer
                    .push_archive_entry::<File>(entry, None)
                    .map_err(|e| CrabError::Format(format!("7z add dir: {e}")))?;
                continue;
            }

            let file = File::open(&item.disk_path)?;
            batch_entries.push(entry);
            batch_readers.push(SourceReader::new(file));
            batch_bytes = batch_bytes.saturating_add(item.size);
            queued_bytes = queued_bytes.saturating_add(item.size);

            if batch_bytes >= flush_limit {
                flush_batch(
                    &mut writer,
                    std::mem::take(&mut batch_entries),
                    std::mem::take(&mut batch_readers),
                    base_done,
                    idx + 1,
                )?;
                base_done = queued_bytes;
                batch_bytes = 0;
            }
        }

        if !batch_entries.is_empty() {
            flush_batch(&mut writer, batch_entries, batch_readers, base_done, total)?;
        }
    } else {
        let mut bytes_done = 0u64;
        for (idx, item) in items.iter().enumerate() {
            check_cancel(cancel)?;
            let entry = SzEntry::from_path(&item.disk_path, item.archive_path.clone());
            if item.is_dir {
                writer
                    .push_archive_entry::<File>(entry, None)
                    .map_err(|e| CrabError::Format(format!("7z add dir: {e}")))?;
            } else {
                let file = File::open(&item.disk_path)?;
                let base_done = bytes_done;
                let item_name = item.archive_path.clone();
                let reader = ProgressReader::new(file, |chunk_done| {
                    emit_progress(
                        progress,
                        "Compressing (7z)",
                        &item_name,
                        idx,
                        total,
                        base_done.saturating_add(chunk_done),
                        bytes_total,
                        start,
                    );
                });
                writer
                    .push_archive_entry(entry, Some(reader))
                    .map_err(|e| CrabError::Format(format!("7z add file: {e}")))?;
                bytes_done = bytes_done.saturating_add(item.size);
            }
        }
    }

    writer
        .finish()
        .map_err(|e| CrabError::Format(format!("7z finish: {e}")))?;
    emit_progress(
        progress,
        "Done",
        "",
        total,
        total,
        bytes_total,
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
    let pw = password
        .filter(|p| !p.is_empty())
        .map(Password::from)
        .unwrap_or_else(Password::empty);

    let mut reader = open_7z_reader(archive_path, pw)
        .map_err(|e| CrabError::Format(format!("7z open error: {e}")))?;
    let total = reader.archive().files.len();
    let bytes_total: u64 = reader.archive().files.iter().map(|f| f.size()).sum();
    let mut bytes_done = 0u64;
    let mut verified = 0usize;
    let mut failed = Vec::new();
    let mut idx = 0usize;
    let mut buf = vec![0u8; 64 * 1024];

    reader
        .for_each_entries(|entry, r| {
            if cancel.is_some_and(CancelToken::is_cancelled) {
                return Err(sevenz_rust2::Error::Other("cancelled".into()));
            }
            let name = entry.name().to_string();
            let cur = idx;
            idx += 1;
            emit_progress(progress, "Testing", &name, cur, total, bytes_done, bytes_total, start);
            if entry.is_directory() {
                verified += 1;
                return Ok(true);
            }
            let mut sink = std::io::sink();
            let base_done = bytes_done;
            match stream_copy_with_progress(&mut &mut *r, &mut sink, &mut buf, cancel, |chunk_done| {
                emit_progress(
                    progress,
                    "Testing",
                    &name,
                    cur,
                    total,
                    base_done.saturating_add(chunk_done),
                    bytes_total,
                    start,
                );
            }) {
                Ok(n) => {
                    bytes_done = bytes_done.saturating_add(n);
                    verified += 1;
                }
                Err(CrabError::Cancelled) => return Err(sevenz_rust2::Error::Other("cancelled".into())),
                Err(e) => failed.push((name, e.to_string())),
            }
            Ok(true)
        })
        .map_err(|e| {
            if cancel.is_some_and(CancelToken::is_cancelled) {
                CrabError::Cancelled
            } else {
                CrabError::Format(format!("7z test error: {e}"))
            }
        })?;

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
    let pw = opts
        .password
        .as_deref()
        .filter(|p| !p.is_empty())
        .map(Password::from)
        .unwrap_or_else(Password::empty);

    let mut reader = open_7z_reader(archive_path, pw)
        .map_err(|e| CrabError::Format(format!("7z open error: {e}")))?;
    let mut matches = Vec::new();
    let max = opts.max_matches;

    reader
        .for_each_entries(|entry, r| {
            if cancel.is_some_and(CancelToken::is_cancelled) || matches.len() >= max {
                return Ok(false);
            }
            if entry.is_directory() {
                return Ok(true);
            }
            let _ = search_stream_for_query(
                entry.name(),
                &mut &mut *r,
                opts,
                &gov,
                cancel,
                &mut matches,
            );
            Ok(matches.len() < max)
        })
        .map_err(|e| CrabError::Format(format!("7z search error: {e}")))?;

    Ok(matches)
}
