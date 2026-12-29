use crate::error::{CrabError, CrabResult};
use crate::formats::rar5_decode::Rar5Decoder;
use crate::formats::{
    check_cancel, count_entries, emit_progress, prepare_extract_target, search_stream_for_query,
    should_include_entry,
};
use crate::security::ResourceGovernor;
use crate::types::{
    ArchiveEntry, ArchiveFormat, ArchiveInfo, CancelToken, ExtractOptions, ProgressCallback,
    SearchMatch, SearchOptions, TestReport,
};
use std::fs::File;
use std::io::{BufReader, BufWriter, Cursor, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::Instant;

const RAR4_SIG: &[u8; 7] = b"Rar!\x1a\x07\x00";
const RAR5_SIG: &[u8; 8] = b"Rar!\x1a\x07\x01\x00";
const MAX_SFX_SCAN: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RarVersion {
    Rar4,
    Rar5,
}

#[derive(Debug, Clone)]
struct RarRecord {
    entry: ArchiveEntry,
    data_offset: u64,
    data_size: u64,
    method_num: u8,
    dict_size: usize,
    extra_dist: bool,
    per_file_solid: bool,
}

/// Scans up to 4 MiB for a RAR4 or RAR5 signature (supports regular `.rar` and SFX `.exe`).
pub fn find_rar_signature(path: &Path) -> CrabResult<Option<(u64, RarVersion)>> {
    let mut f = File::open(path)?;
    let file_len = f.metadata()?.len();
    let scan_len = (file_len as usize).min(MAX_SFX_SCAN);
    let mut buf = vec![0u8; scan_len];
    f.read_exact(&mut buf)?;

    if let Some(pos) = buf.windows(8).position(|w| w == RAR5_SIG) {
        return Ok(Some((pos as u64, RarVersion::Rar5)));
    }
    if let Some(pos) = buf.windows(7).position(|w| w == RAR4_SIG) {
        return Ok(Some((pos as u64, RarVersion::Rar4)));
    }
    Ok(None)
}

pub fn inspect_and_list(path: &Path) -> CrabResult<(ArchiveInfo, Vec<ArchiveEntry>)> {
    let file_size = std::fs::metadata(path)?.len();
    let Some((offset, version)) = find_rar_signature(path)? else {
        return Err(CrabError::Format("RAR4/RAR5 signature not found".into()));
    };

    let format = if offset > 0 {
        ArchiveFormat::RarSfx
    } else {
        ArchiveFormat::Rar
    };

    let mut reader = BufReader::new(File::open(path)?);
    let (records, is_solid, is_encrypted, has_recovery, is_multivolume, mut notes) = match version {
        RarVersion::Rar5 => parse_rar5(&mut reader, offset + 8, file_size)?,
        RarVersion::Rar4 => parse_rar4(&mut reader, offset + 7, file_size)?,
    };

    match version {
        RarVersion::Rar5 => notes.push(
            "Pure-Rust RAR5 engine: native listing, extraction, testing & search (m0-m5 + solid + filters)."
                .into(),
        ),
        RarVersion::Rar4 => notes.push(
            "Pure-Rust RAR4 parser: native listing, inspection & Store (0x30) extraction.".into(),
        ),
    }

    let entries: Vec<ArchiveEntry> = records.into_iter().map(|r| r.entry).collect();
    let (file_count, dir_count, unpacked_total, packed_total) = count_entries(&entries);

    let info = ArchiveInfo {
        format,
        file_size,
        unpacked_total,
        packed_total,
        file_count,
        dir_count,
        is_solid,
        is_encrypted,
        has_recovery,
        is_multivolume,
        sfx_offset: if offset > 0 { Some(offset) } else { None },
        comment: None,
        notes,
    };

    Ok((info, entries))
}

fn decode_rar_record(
    reader: &mut BufReader<File>,
    version: RarVersion,
    rec: &RarRecord,
    rar5_dec: &mut Option<Rar5Decoder>,
    on_bytes: Option<&mut dyn FnMut(u64)>,
) -> CrabResult<Vec<u8>> {
    if rec.entry.encrypted {
        return Err(CrabError::Encrypted(format!(
            "entry '{}' is encrypted",
            rec.entry.path
        )));
    }
    if rec.entry.is_dir {
        return Ok(Vec::new());
    }

    reader.seek(SeekFrom::Start(rec.data_offset))?;
    let mut packed = vec![0u8; rec.data_size as usize];
    reader.read_exact(&mut packed)?;

    match version {
        RarVersion::Rar5 => {
            if rec.method_num == 0 {
                return Ok(packed);
            }
            let dec = rar5_dec.get_or_insert_with(|| Rar5Decoder::new(rec.dict_size, rec.extra_dist));
            dec.ensure_window_size(rec.dict_size);
            dec.decode_file(&packed, rec.entry.size, rec.per_file_solid, on_bytes)
        }
        RarVersion::Rar4 => {
            if rec.method_num == 0x30 {
                Ok(packed)
            } else {
                Err(CrabError::Unsupported(format!(
                    "RAR4 compressed method 0x{:02x} for '{}' requires RAR5 or Store (0x30) in pure-Rust mode",
                    rec.method_num, rec.entry.path
                )))
            }
        }
    }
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
    let file_size = std::fs::metadata(archive_path)?.len();
    let Some((offset, version)) = find_rar_signature(archive_path)? else {
        return Err(CrabError::Format("RAR4/RAR5 signature not found".into()));
    };

    let mut reader = BufReader::with_capacity(gov.io_buffer_bytes, File::open(archive_path)?);
    let (records, is_solid, is_encrypted, _has_recovery, _is_multivolume, _notes) = match version {
        RarVersion::Rar5 => parse_rar5(&mut reader, offset + 8, file_size)?,
        RarVersion::Rar4 => parse_rar4(&mut reader, offset + 7, file_size)?,
    };

    if is_encrypted && records.is_empty() {
        return Err(CrabError::Encrypted(
            "RAR encrypted headers require password".into(),
        ));
    }

    let last_wanted_idx = records
        .iter()
        .rposition(|r| should_include_entry(&r.entry.path, opts.selected_entries.as_deref()));
    let Some(last_wanted_idx) = last_wanted_idx else {
        return Ok(0);
    };

    let total = records.len();
    let bytes_total: u64 = records.iter().map(|r| r.entry.size).sum();
    let mut bytes_done = 0u64;
    let mut extracted = 0usize;
    let mut rar5_dec: Option<Rar5Decoder> = None;

    for (idx, rec) in records.iter().enumerate() {
        if idx > last_wanted_idx {
            break;
        }
        check_cancel(cancel)?;
        let name = &rec.entry.path;
        let wanted = should_include_entry(name, opts.selected_entries.as_deref());

        if rec.entry.is_dir {
            if wanted
                && opts.full_paths
                && let Some(target) = prepare_extract_target(dest_dir, name, true, opts.overwrite)?
            {
                std::fs::create_dir_all(target)?;
            }
            continue;
        }

        // Solid RAR5 streams must decode all preceding files from the block start to keep the sliding dictionary in sync
        let must_decode = wanted
            || (version == RarVersion::Rar5 && (is_solid || rec.per_file_solid || rar5_dec.is_some()));
        if !must_decode {
            continue;
        }

        if let Some(limit) = opts.max_total_bytes
            && wanted
            && bytes_done.saturating_add(rec.entry.size) > limit
        {
            return Err(CrabError::ResourceLimit(format!(
                "extraction exceeds limit of {limit} bytes"
            )));
        }

        emit_progress(
            progress,
            "Extracting RAR",
            name,
            idx,
            total,
            bytes_done,
            bytes_total,
            start,
        );

        let base_done = bytes_done;
        let mut cb = |chunk: u64| {
            emit_progress(
                progress,
                "Extracting RAR",
                name,
                idx,
                total,
                base_done.saturating_add(chunk),
                bytes_total,
                start,
            );
        };
        let data = decode_rar_record(&mut reader, version, rec, &mut rar5_dec, Some(&mut cb))?;
        if !opts.keep_broken
            && let Some(expected_crc) = rec.entry.crc32
        {
            let got = crc32fast::hash(&data);
            if got != expected_crc {
                return Err(CrabError::Corrupt(format!(
                    "RAR CRC32 mismatch for '{name}' (got {got:#010x}, expected {expected_crc:#010x})"
                )));
            }
        }

        if wanted
            && let Some(target) =
                prepare_extract_target(dest_dir, name, opts.full_paths, opts.overwrite)?
        {
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let mut out = BufWriter::with_capacity(gov.io_buffer_bytes, File::create(&target)?);
            out.write_all(&data)?;
            out.flush()?;
            extracted += 1;
        }
        bytes_done = bytes_done.saturating_add(data.len() as u64);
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
    let file_size = std::fs::metadata(archive_path)?.len();
    let Some((offset, version)) = find_rar_signature(archive_path)? else {
        return Err(CrabError::Format("RAR4/RAR5 signature not found".into()));
    };

    let mut reader = BufReader::with_capacity(256 * 1024, File::open(archive_path)?);
    let (records, _, is_encrypted, _, _, _) = match version {
        RarVersion::Rar5 => parse_rar5(&mut reader, offset + 8, file_size)?,
        RarVersion::Rar4 => parse_rar4(&mut reader, offset + 7, file_size)?,
    };

    if is_encrypted && records.is_empty() {
        return Err(CrabError::Encrypted("RAR headers are encrypted".into()));
    }

    let total = records.len();
    let bytes_total: u64 = records.iter().map(|r| r.entry.size).sum();
    let mut bytes_done = 0u64;
    let mut verified = 0usize;
    let mut failed = Vec::new();
    let mut rar5_dec: Option<Rar5Decoder> = None;

    for (idx, rec) in records.iter().enumerate() {
        check_cancel(cancel)?;
        let name = rec.entry.path.clone();
        emit_progress(
            progress,
            "Testing RAR",
            &name,
            idx,
            total,
            bytes_done,
            bytes_total,
            start,
        );
        if rec.entry.is_dir {
            verified += 1;
            continue;
        }

        let base_done = bytes_done;
        let mut cb = |chunk: u64| {
            emit_progress(
                progress,
                "Testing RAR",
                &name,
                idx,
                total,
                base_done.saturating_add(chunk),
                bytes_total,
                start,
            );
        };
        match decode_rar_record(&mut reader, version, rec, &mut rar5_dec, Some(&mut cb)) {
            Ok(data) => {
                bytes_done = bytes_done.saturating_add(data.len() as u64);
                if let Some(expected) = rec.entry.crc32 {
                    let got = crc32fast::hash(&data);
                    if got == expected {
                        verified += 1;
                    } else {
                        failed.push((
                            name,
                            format!("CRC32 mismatch ({got:#010x} != {expected:#010x})"),
                        ));
                    }
                } else {
                    verified += 1;
                }
            }
            Err(CrabError::Cancelled) => return Err(CrabError::Cancelled),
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
    let file_size = std::fs::metadata(archive_path)?.len();
    let Some((offset, version)) = find_rar_signature(archive_path)? else {
        return Err(CrabError::Format("RAR4/RAR5 signature not found".into()));
    };

    let mut reader = BufReader::with_capacity(gov.io_buffer_bytes, File::open(archive_path)?);
    let (records, _, _, _, _, _) = match version {
        RarVersion::Rar5 => parse_rar5(&mut reader, offset + 8, file_size)?,
        RarVersion::Rar4 => parse_rar4(&mut reader, offset + 7, file_size)?,
    };

    let mut matches = Vec::new();
    let mut rar5_dec: Option<Rar5Decoder> = None;
    for rec in &records {
        check_cancel(cancel)?;
        if matches.len() >= opts.max_matches {
            break;
        }
        if rec.entry.is_dir {
            continue;
        }
        if let Ok(data) = decode_rar_record(&mut reader, version, rec, &mut rar5_dec, None) {
            let mut cur = Cursor::new(data);
            search_stream_for_query(&rec.entry.path, &mut cur, opts, &gov, cancel, &mut matches)?;
        }
    }
    Ok(matches)
}

fn read_vint<R: Read>(r: &mut R) -> std::io::Result<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let mut b = [0u8; 1];
        r.read_exact(&mut b)?;
        val |= ((b[0] & 0x7f) as u64) << shift;
        if (b[0] & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "RAR5 vint overflow",
    ))
}

fn read_vint_slice(data: &[u8], cursor: &mut usize) -> Option<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let &b = data.get(*cursor)?;
        *cursor += 1;
        val |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
    }
    None
}

/// Checks RAR5 header extra area (`hdr[hdr.len() - extra_size..]`) for FHEXTRA_CRYPT (type 1).
fn has_rar5_crypt_extra(hdr: &[u8], extra_size: usize) -> bool {
    let Some(start) = hdr.len().checked_sub(extra_size) else {
        return false;
    };
    let mut c = start;
    while c < hdr.len() {
        let Some(rec_size) = read_vint_slice(hdr, &mut c) else {
            break;
        };
        let next = c.saturating_add(rec_size as usize);
        if next > hdr.len() || next <= c {
            break;
        }
        if let Some(rec_type) = read_vint_slice(hdr, &mut c)
            && rec_type == 1
        {
            return true;
        }
        c = next;
    }
    false
}

fn parse_rar5(
    reader: &mut BufReader<File>,
    start: u64,
    file_size: u64,
) -> CrabResult<(Vec<RarRecord>, bool, bool, bool, bool, Vec<String>)> {
    reader.seek(SeekFrom::Start(start))?;
    let mut records = Vec::new();
    let mut is_solid = false;
    let mut is_encrypted = false;
    let mut has_recovery = false;
    let mut is_multivolume = false;
    let mut notes = vec!["Detected RAR 5.0 container".to_string()];

    while reader.stream_position()? + 5 <= file_size {
        let mut crc_bytes = [0u8; 4];
        if reader.read_exact(&mut crc_bytes).is_err() {
            break;
        }
        let Ok(hdr_size) = read_vint(reader) else {
            break;
        };
        if hdr_size == 0 || hdr_size > 16 * 1024 * 1024 {
            break;
        }
        let mut hdr = vec![0u8; hdr_size as usize];
        if reader.read_exact(&mut hdr).is_err() {
            break;
        }
        let data_offset = reader.stream_position()?;

        let mut c = 0usize;
        let Some(hdr_type) = read_vint_slice(&hdr, &mut c) else { break };
        let Some(hdr_flags) = read_vint_slice(&hdr, &mut c) else { break };

        let extra_size = if (hdr_flags & 0x0001) != 0 {
            read_vint_slice(&hdr, &mut c).unwrap_or(0) as usize
        } else {
            0
        };
        let data_size = if (hdr_flags & 0x0002) != 0 {
            read_vint_slice(&hdr, &mut c).unwrap_or(0)
        } else {
            0
        };

        match hdr_type {
            1 => {
                let arch_flags = read_vint_slice(&hdr, &mut c).unwrap_or(0);
                is_multivolume = (arch_flags & 0x0001) != 0;
                is_solid = (arch_flags & 0x0004) != 0;
                has_recovery = (arch_flags & 0x0008) != 0;
                if (arch_flags & 0x0010) != 0 {
                    notes.push("Archive is locked (RAR5 lock flag)".into());
                }
            }
            2 | 3 => {
                let file_flags = read_vint_slice(&hdr, &mut c).unwrap_or(0);
                let unpacked_size = read_vint_slice(&hdr, &mut c).unwrap_or(0);
                let _attrs = read_vint_slice(&hdr, &mut c).unwrap_or(0);
                let modified_unix = if (file_flags & 0x0002) != 0 && c + 4 <= hdr.len() {
                    let ts = u32::from_le_bytes(hdr[c..c + 4].try_into().unwrap_or([0; 4])) as i64;
                    c += 4;
                    Some(ts)
                } else {
                    None
                };
                let crc32 = if (file_flags & 0x0004) != 0 && c + 4 <= hdr.len() {
                    let crc = u32::from_le_bytes(hdr[c..c + 4].try_into().unwrap_or([0; 4]));
                    c += 4;
                    Some(crc)
                } else {
                    None
                };
                let comp_info = read_vint_slice(&hdr, &mut c).unwrap_or(0);
                let _host_os = read_vint_slice(&hdr, &mut c).unwrap_or(0);
                let name_len = read_vint_slice(&hdr, &mut c).unwrap_or(0) as usize;
                let name = if c + name_len <= hdr.len() {
                    String::from_utf8_lossy(&hdr[c..c + name_len]).to_string()
                } else {
                    format!("entry_{}", records.len())
                };

                let is_dir = (file_flags & 0x0001) != 0;
                let algo_ver = (comp_info & 0x3f) as u8;
                let per_file_solid = (comp_info & 0x40) != 0;
                let method_num = ((comp_info >> 7) & 0x07) as u8;
                let dict_bits = ((comp_info >> 10) & 0x0f) as u32;
                let dict_size = (128usize * 1024).checked_shl(dict_bits).unwrap_or(32 * 1024 * 1024);

                let method = match method_num {
                    0 => "RAR5 Store".to_string(),
                    m => format!("RAR5 m{m}"),
                };

                let entry_encrypted = extra_size > 0
                    && hdr_type == 2
                    && has_rar5_crypt_extra(&hdr, extra_size);
                if entry_encrypted {
                    is_encrypted = true;
                }

                if hdr_type == 2 {
                    records.push(RarRecord {
                        entry: ArchiveEntry {
                            index: records.len(),
                            path: name,
                            is_dir,
                            is_symlink: false,
                            size: unpacked_size,
                            packed_size: Some(data_size),
                            crc32,
                            modified_unix,
                            method,
                            encrypted: entry_encrypted,
                            solid: is_solid || per_file_solid,
                        },
                        data_offset,
                        data_size,
                        method_num,
                        dict_size,
                        extra_dist: algo_ver >= 1,
                        per_file_solid,
                    });
                }
            }
            4 => {
                is_encrypted = true;
                notes.push(
                    "RAR5 encrypted headers detected (file list hidden without password)".into(),
                );
                break;
            }
            5 => break,
            _ => {}
        }

        if data_size > 0 {
            let next = data_offset.saturating_add(data_size);
            if next > file_size {
                break;
            }
            reader.seek(SeekFrom::Start(next))?;
        }
    }

    Ok((records, is_solid, is_encrypted, has_recovery, is_multivolume, notes))
}

fn parse_rar4(
    reader: &mut BufReader<File>,
    start: u64,
    file_size: u64,
) -> CrabResult<(Vec<RarRecord>, bool, bool, bool, bool, Vec<String>)> {
    reader.seek(SeekFrom::Start(start))?;
    let mut records = Vec::new();
    let mut is_solid = false;
    let mut is_encrypted = false;
    let mut has_recovery = false;
    let mut is_multivolume = false;
    let notes = vec!["Detected RAR 4.x container".to_string()];

    while reader.stream_position()? + 7 <= file_size {
        let mut base = [0u8; 7];
        if reader.read_exact(&mut base).is_err() {
            break;
        }
        let htype = base[2];
        let hflags = u16::from_le_bytes([base[3], base[4]]);
        let hsize = u16::from_le_bytes([base[5], base[6]]) as usize;
        if hsize < 7 {
            break;
        }
        let mut body = vec![0u8; hsize - 7];
        if reader.read_exact(&mut body).is_err() {
            break;
        }
        let data_offset = reader.stream_position()?;

        let mut add_size: u64 = if (hflags & 0x8000) != 0 && body.len() >= 4 {
            u32::from_le_bytes(body[0..4].try_into().unwrap_or([0; 4])) as u64
        } else {
            0
        };

        match htype {
            0x73 => {
                is_multivolume = (hflags & 0x0001) != 0;
                is_solid = (hflags & 0x0008) != 0;
                has_recovery = (hflags & 0x0040) != 0;
                if (hflags & 0x0080) != 0 {
                    is_encrypted = true;
                    break;
                }
            }
            0x74 => {
                if body.len() >= 25 {
                    let pack_low = u32::from_le_bytes(body[0..4].try_into().unwrap_or([0; 4])) as u64;
                    let unp_low = u32::from_le_bytes(body[4..8].try_into().unwrap_or([0; 4])) as u64;
                    let crc32 = u32::from_le_bytes(body[9..13].try_into().unwrap_or([0; 4]));
                    let method_byte = body[18];
                    let name_size = u16::from_le_bytes(body[19..21].try_into().unwrap_or([0; 2])) as usize;

                    let (pack_size, unp_size, name_off) = if (hflags & 0x0100) != 0 && body.len() >= 33 {
                        let pack_hi = u32::from_le_bytes(body[25..29].try_into().unwrap_or([0; 4])) as u64;
                        let unp_hi = u32::from_le_bytes(body[29..33].try_into().unwrap_or([0; 4])) as u64;
                        ((pack_hi << 32) | pack_low, (unp_hi << 32) | unp_low, 33)
                    } else {
                        (pack_low, unp_low, 25)
                    };
                    add_size = pack_size;

                    let name = if name_off + name_size <= body.len() {
                        String::from_utf8_lossy(&body[name_off..name_off + name_size])
                            .split('\0')
                            .next()
                            .unwrap_or("")
                            .to_string()
                    } else {
                        format!("entry_{}", records.len())
                    };
                    let encrypted = (hflags & 0x0004) != 0;
                    if encrypted {
                        is_encrypted = true;
                    }
                    let is_dir = (hflags & 0x00e0) == 0x00e0;
                    let per_file_solid = (hflags & 0x0010) != 0;
                    records.push(RarRecord {
                        entry: ArchiveEntry {
                            index: records.len(),
                            path: name,
                            is_dir,
                            is_symlink: false,
                            size: unp_size,
                            packed_size: Some(pack_size),
                            crc32: Some(crc32),
                            modified_unix: None,
                            method: format!("RAR4 0x{method_byte:02x}"),
                            encrypted,
                            solid: per_file_solid,
                        },
                        data_offset,
                        data_size: pack_size,
                        method_num: method_byte,
                        dict_size: 4 * 1024 * 1024,
                        extra_dist: false,
                        per_file_solid,
                    });
                }
            }
            0x7b => break,
            _ => {}
        }

        if add_size > 0 {
            let next = data_offset.saturating_add(add_size);
            if next > file_size {
                break;
            }
            reader.seek(SeekFrom::Start(next))?;
        }
    }

    Ok((records, is_solid, is_encrypted, has_recovery, is_multivolume, notes))
}
