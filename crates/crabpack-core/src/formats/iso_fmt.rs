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
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::Instant;

const SECTOR_SIZE: u64 = 2048;

#[derive(Debug, Clone)]
struct IsoRecord {
    path: String,
    is_dir: bool,
    extent_lba: u32,
    size: u64,
}

fn read_sector(f: &mut BufReader<File>, lba: u64) -> CrabResult<[u8; 2048]> {
    f.seek(SeekFrom::Start(lba * SECTOR_SIZE))?;
    let mut buf = [0u8; 2048];
    f.read_exact(&mut buf)?;
    Ok(buf)
}

fn decode_iso_name(raw: &[u8], joliet: bool) -> String {
    let s = if joliet {
        let u16s: Vec<u16> = raw
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&u16s)
    } else {
        String::from_utf8_lossy(raw).into_owned()
    };
    // Strip ISO-9660 ";1" version suffix.
    s.split(';').next().unwrap_or(&s).trim_end_matches('.').to_string()
}

fn walk_iso_dir(
    f: &mut BufReader<File>,
    lba: u32,
    size: u32,
    prefix: &str,
    joliet: bool,
    depth: usize,
    out: &mut Vec<IsoRecord>,
) -> CrabResult<()> {
    if depth > 64 || size == 0 || size > 64 * 1024 * 1024 {
        return Ok(());
    }
    f.seek(SeekFrom::Start(lba as u64 * SECTOR_SIZE))?;
    let mut buf = vec![0u8; size as usize];
    f.read_exact(&mut buf)?;

    let mut pos = 0usize;
    while pos < buf.len() {
        let rec_len = buf[pos] as usize;
        if rec_len == 0 {
            // Advance to next 2048-byte sector boundary.
            let next_sector = ((pos / 2048) + 1) * 2048;
            if next_sector >= buf.len() {
                break;
            }
            pos = next_sector;
            continue;
        }
        if pos + rec_len > buf.len() || rec_len < 34 {
            break;
        }
        let rec = &buf[pos..pos + rec_len];
        let ext_lba = u32::from_le_bytes(rec[2..6].try_into().unwrap());
        let data_len = u32::from_le_bytes(rec[10..14].try_into().unwrap());
        let flags = rec[25];
        let id_len = rec[32] as usize;
        if 33 + id_len <= rec.len() {
            let id_bytes = &rec[33..33 + id_len];
            // Skip "." (0x00) and ".." (0x01)
            if id_bytes != [0] && id_bytes != [1] {
                let name = decode_iso_name(id_bytes, joliet);
                if !name.is_empty() {
                    let is_dir = (flags & 0x02) != 0;
                    let full = if prefix.is_empty() {
                        name
                    } else {
                        format!("{prefix}/{name}")
                    };
                    out.push(IsoRecord {
                        path: if is_dir {
                            format!("{full}/")
                        } else {
                            full.clone()
                        },
                        is_dir,
                        extent_lba: ext_lba,
                        size: if is_dir { 0 } else { data_len as u64 },
                    });
                    if is_dir {
                        walk_iso_dir(f, ext_lba, data_len, &full, joliet, depth + 1, out)?;
                    }
                }
            }
        }
        pos += rec_len;
    }
    Ok(())
}

fn parse_iso_records(path: &Path) -> CrabResult<(Vec<IsoRecord>, Option<String>, bool)> {
    let file_len = std::fs::metadata(path)?.len();
    let mut f = BufReader::new(File::open(path)?);
    if file_len < 17 * SECTOR_SIZE {
        return Err(CrabError::Format("file too small to be ISO-9660".into()));
    }

    let mut primary_root: Option<(u32, u32, String)> = None;
    let mut joliet_root: Option<(u32, u32)> = None;

    for lba in 16u64..64 {
        if (lba + 1) * SECTOR_SIZE > file_len {
            break;
        }
        let sec = read_sector(&mut f, lba)?;
        if &sec[1..6] != b"CD001" {
            break;
        }
        match sec[0] {
            1 => {
                // Primary Volume Descriptor
                let vol_id = String::from_utf8_lossy(&sec[40..72]).trim().to_string();
                let root_rec = &sec[156..190];
                let root_lba = u32::from_le_bytes(root_rec[2..6].try_into().unwrap());
                let root_len = u32::from_le_bytes(root_rec[10..14].try_into().unwrap());
                primary_root = Some((root_lba, root_len, vol_id));
            }
            2 => {
                // Supplementary Volume Descriptor: check Joliet UCS-2 escape sequence
                let esc = &sec[88..91];
                if esc == b"%/@" || esc == b"%/C" || esc == b"%/E" {
                    let root_rec = &sec[156..190];
                    let root_lba = u32::from_le_bytes(root_rec[2..6].try_into().unwrap());
                    let root_len = u32::from_le_bytes(root_rec[10..14].try_into().unwrap());
                    joliet_root = Some((root_lba, root_len));
                }
            }
            255 => break,
            _ => {}
        }
    }

    let Some((p_lba, p_len, vol_id)) = primary_root else {
        return Err(CrabError::Format("ISO-9660 Primary Volume Descriptor not found".into()));
    };

    let mut records = Vec::new();
    let (root_lba, root_len, is_joliet) = match joliet_root {
        Some((jl, jlen)) => (jl, jlen, true),
        None => (p_lba, p_len, false),
    };
    walk_iso_dir(&mut f, root_lba, root_len, "", is_joliet, 0, &mut records)?;
    let comment = (!vol_id.is_empty()).then(|| format!("Volume: {vol_id}"));
    Ok((records, comment, is_joliet))
}

pub fn inspect_and_list(path: &Path) -> CrabResult<(ArchiveInfo, Vec<ArchiveEntry>)> {
    let file_size = std::fs::metadata(path)?.len();
    let (records, comment, is_joliet) = parse_iso_records(path)?;
    let entries: Vec<ArchiveEntry> = records
        .iter()
        .enumerate()
        .map(|(i, r)| ArchiveEntry {
            index: i,
            path: r.path.clone(),
            is_dir: r.is_dir,
            is_symlink: false,
            size: r.size,
            packed_size: (!r.is_dir).then_some(r.size),
            crc32: None,
            modified_unix: None,
            method: if is_joliet {
                "ISO-9660 Joliet".into()
            } else {
                "ISO-9660".into()
            },
            encrypted: false,
            solid: false,
        })
        .collect();

    let (file_count, dir_count, unpacked_total, _) = count_entries(&entries);
    let info = ArchiveInfo {
        format: ArchiveFormat::Iso,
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
        comment,
        notes: vec!["Pure-Rust ISO-9660 / Joliet disc image reader".into()],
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
    let (records, _, _) = parse_iso_records(archive_path)?;
    let total = records.len();
    let bytes_total: u64 = records.iter().map(|r| r.size).sum();

    let mut src = BufReader::with_capacity(gov.io_buffer_bytes, File::open(archive_path)?);
    let mut buf = vec![0u8; gov.io_buffer_bytes];
    let mut bytes_done = 0u64;
    let mut extracted = 0usize;

    for (idx, rec) in records.iter().enumerate() {
        check_cancel(cancel)?;
        if !should_include_entry(&rec.path, opts.selected_entries.as_deref()) {
            continue;
        }
        if let Some(limit) = opts.max_total_bytes
            && bytes_done.saturating_add(rec.size) > limit
        {
            return Err(CrabError::ResourceLimit(format!(
                "extraction exceeds limit of {limit} bytes"
            )));
        }

        if rec.is_dir {
            if opts.full_paths
                && let Some(target) =
                    prepare_extract_target(dest_dir, &rec.path, true, opts.overwrite)?
            {
                std::fs::create_dir_all(target)?;
            }
            continue;
        }

        let Some(target) =
            prepare_extract_target(dest_dir, &rec.path, opts.full_paths, opts.overwrite)?
        else {
            continue;
        };
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }

        src.seek(SeekFrom::Start(rec.extent_lba as u64 * SECTOR_SIZE))?;
        let mut bounded = (&mut src).take(rec.size);
        let mut out = BufWriter::with_capacity(gov.io_buffer_bytes, File::create(&target)?);
        let base_done = bytes_done;
        let copied = stream_copy_with_progress(&mut bounded, &mut out, &mut buf, cancel, |chunk| {
            emit_progress(
                progress,
                "Extracting ISO",
                &rec.path,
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

pub fn test(
    archive_path: &Path,
    progress: Option<&ProgressCallback>,
    cancel: Option<&CancelToken>,
) -> CrabResult<TestReport> {
    let start = Instant::now();
    let (records, _, _) = parse_iso_records(archive_path)?;
    let total = records.len();
    let bytes_total: u64 = records.iter().map(|r| r.size).sum();
    let mut src = BufReader::new(File::open(archive_path)?);
    let mut sink = std::io::sink();
    let mut buf = vec![0u8; 64 * 1024];
    let mut bytes_done = 0u64;
    let mut verified = 0usize;
    let mut failed = Vec::new();

    for (idx, rec) in records.iter().enumerate() {
        check_cancel(cancel)?;
        if rec.is_dir {
            verified += 1;
            continue;
        }
        src.seek(SeekFrom::Start(rec.extent_lba as u64 * SECTOR_SIZE))?;
        let mut bounded = (&mut src).take(rec.size);
        let base_done = bytes_done;
        match stream_copy_with_progress(&mut bounded, &mut sink, &mut buf, cancel, |chunk| {
            emit_progress(
                progress,
                "Testing ISO",
                &rec.path,
                idx,
                total,
                base_done.saturating_add(chunk),
                bytes_total,
                start,
            );
        }) {
            Ok(n) if n == rec.size => {
                bytes_done = bytes_done.saturating_add(n);
                verified += 1;
            }
            Ok(n) => failed.push((rec.path.clone(), format!("truncated extent ({n}/{})", rec.size))),
            Err(CrabError::Cancelled) => return Err(CrabError::Cancelled),
            Err(e) => failed.push((rec.path.clone(), e.to_string())),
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
    let (records, _, _) = parse_iso_records(archive_path)?;
    let mut src = BufReader::new(File::open(archive_path)?);
    let mut matches = Vec::new();

    for rec in records {
        check_cancel(cancel)?;
        if matches.len() >= opts.max_matches {
            break;
        }
        if rec.is_dir {
            continue;
        }
        src.seek(SeekFrom::Start(rec.extent_lba as u64 * SECTOR_SIZE))?;
        let mut bounded = (&mut src).take(rec.size);
        search_stream_for_query(&rec.path, &mut bounded, opts, &gov, cancel, &mut matches)?;
    }
    Ok(matches)
}
