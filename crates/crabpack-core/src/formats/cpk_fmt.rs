use crate::error::{CrabError, CrabResult};
use crate::formats::{
    check_cancel, collect_source_items, count_entries, emit_progress, prepare_extract_target,
    search_stream_for_query, should_include_entry,
};
use crate::security::ResourceGovernor;
use crate::types::{
    ArchiveEntry, ArchiveFormat, ArchiveInfo, CancelToken, CodecKind, CompressionLevel,
    CreateOptions, ExtractOptions, ProgressCallback, SearchMatch, SearchOptions, TestReport,
};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use lzma_rust2::filter::bcj::{BcjReader, BcjWriter};
use lzma_rust2::{Lzma2Options, Lzma2Reader, Lzma2Writer};
use pbkdf2::pbkdf2_hmac;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{BufReader, BufWriter, Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

const CPK_MAGIC: &[u8; 8] = b"CRABPK\x01\x00";
const CPK_END_MAGIC: &[u8; 8] = b"CPKEND01";
const FLAG_SOLID: u16 = 1 << 0;
const FLAG_ENCRYPTED_DATA: u16 = 1 << 1;
const FLAG_ENCRYPTED_HEADER: u16 = 1 << 2;
const FLAG_RECOVERY_PARITY: u16 = 1 << 3;
const PBKDF2_ROUNDS: u32 = 100_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CpkBlockMeta {
    offset: u64,
    raw_len: u32,
    comp_len: u32,
    blake3: [u8; 32],
    #[serde(default)]
    bcj_x86: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CpkFileRecord {
    path: String,
    is_dir: bool,
    size: u64,
    crc32: u32,
    modified_unix: Option<i64>,
    block_index: usize,
    offset_in_block: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CpkManifest {
    codec: CodecKind,
    solid: bool,
    comment: Option<String>,
    blocks: Vec<CpkBlockMeta>,
    files: Vec<CpkFileRecord>,
    parity_offset: Option<u64>,
    parity_len: u32,
    parity_blake3: Option<[u8; 32]>,
}

struct CpkHeader {
    base_offset: u64,
    flags: u16,
    codec: CodecKind,
    salt: [u8; 16],
    nonce_base: [u8; 12],
    manifest_offset: u64,
    manifest_len: u32,
    manifest_encrypted: bool,
}

pub fn find_cpk_sfx_offset(path: &Path) -> CrabResult<Option<u64>> {
    let mut f = File::open(path)?;
    let len = f.metadata()?.len();
    if len < 24 {
        return Ok(None);
    }
    f.seek(SeekFrom::End(-16))?;
    let mut tail = [0u8; 16];
    f.read_exact(&mut tail)?;
    if &tail[..8] != CPK_END_MAGIC {
        return Ok(None);
    }
    let start_off = u64::from_le_bytes(tail[8..16].try_into().unwrap());
    if start_off < len {
        f.seek(SeekFrom::Start(start_off))?;
        let mut mag = [0u8; 8];
        if f.read_exact(&mut mag).is_ok() && &mag == CPK_MAGIC {
            return Ok(Some(start_off));
        }
    }
    Ok(None)
}

fn derive_key(password: &str, salt: &[u8; 16]) -> [u8; 32] {
    let mut key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, PBKDF2_ROUNDS, &mut key);
    key
}

fn make_nonce(base: &[u8; 12], index: u64) -> [u8; 12] {
    let mut out = *base;
    let idx_bytes = index.to_le_bytes();
    for i in 0..8 {
        out[4 + i] ^= idx_bytes[i];
    }
    out
}

fn encrypt_bytes(key_bytes: &[u8; 32], nonce_bytes: &[u8; 12], data: &[u8]) -> CrabResult<Vec<u8>> {
    let key = Key::<Aes256Gcm>::from(*key_bytes);
    let cipher = Aes256Gcm::new(&key);
    let nonce = Nonce::from(*nonce_bytes);
    cipher
        .encrypt(&nonce, data)
        .map_err(|_| CrabError::Encrypted("AES-256-GCM encryption failed".into()))
}

fn decrypt_bytes(key_bytes: &[u8; 32], nonce_bytes: &[u8; 12], data: &[u8]) -> CrabResult<Vec<u8>> {
    let key = Key::<Aes256Gcm>::from(*key_bytes);
    let cipher = Aes256Gcm::new(&key);
    let nonce = Nonce::from(*nonce_bytes);
    cipher
        .decrypt(&nonce, data)
        .map_err(|_| CrabError::Encrypted("incorrect password or tampered ciphertext".into()))
}

fn codec_to_u8(c: CodecKind) -> u8 {
    match c {
        CodecKind::Store => 0,
        CodecKind::Lz4 => 1,
        CodecKind::Deflate => 2,
        CodecKind::Lzma2 => 3,
        _ => 3,
    }
}

fn u8_to_codec(b: u8) -> CodecKind {
    match b {
        0 => CodecKind::Store,
        1 => CodecKind::Lz4,
        2 => CodecKind::Deflate,
        3 => CodecKind::Lzma2,
        _ => CodecKind::Unknown,
    }
}

fn is_cpk_exec_ext(path: &str) -> bool {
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
            | Some("efi")
            | Some("so")
            | Some("pyd")
    )
}

fn cpk_lzma_dict(level: CompressionLevel, gov: &ResourceGovernor) -> u32 {
    let mib = 1024 * 1024;
    let want = match level {
        CompressionLevel::Store => 64 * 1024,
        CompressionLevel::Fastest => mib,
        CompressionLevel::Fast => 4 * mib,
        CompressionLevel::Normal => 16 * mib,
        CompressionLevel::Maximum | CompressionLevel::Ultra => 32 * mib,
    };
    if gov.eco_mode {
        want.min(gov.lzma_dict_bytes.max(4 * mib))
    } else {
        want
    }
}

fn compress_chunk(
    data: &[u8],
    codec: CodecKind,
    level: CompressionLevel,
    dict_bytes: u32,
    use_bcj: bool,
) -> CrabResult<Vec<u8>> {
    if level == CompressionLevel::Store || codec == CodecKind::Store {
        return Ok(data.to_vec());
    }
    match codec {
        CodecKind::Lz4 => Ok(lz4_flex::block::compress_prepend_size(data)),
        CodecKind::Deflate => {
            let mut enc = DeflateEncoder::new(
                Vec::with_capacity(data.len() / 2),
                Compression::new(level.zip_level().clamp(0, 9) as u32),
            );
            enc.write_all(data)?;
            Ok(enc.finish()?)
        }
        _ => {
            let filtered_storage;
            let input_slice = if use_bcj {
                let mut tmp = Vec::with_capacity(data.len());
                {
                    let mut bcj = BcjWriter::new_x86(Cursor::new(&mut tmp), 0);
                    bcj.write_all(data)?;
                    bcj.finish()?;
                }
                filtered_storage = tmp;
                filtered_storage.as_slice()
            } else {
                data
            };
            let mut opts = Lzma2Options::with_preset(level.lzma_preset());
            opts.lzma_options.dict_size = dict_bytes.clamp(64 * 1024, 64 * 1024 * 1024);
            let mut out = Vec::with_capacity(input_slice.len() / 2);
            let mut w = Lzma2Writer::new(&mut out, opts);
            w.write_all(input_slice)?;
            w.finish()?;
            Ok(out)
        }
    }
}

fn decompress_chunk(
    data: &[u8],
    codec: CodecKind,
    raw_len: usize,
    bcj_x86: bool,
) -> CrabResult<Vec<u8>> {
    let decoded = match codec {
        CodecKind::Store => data.to_vec(),
        CodecKind::Lz4 => lz4_flex::block::decompress_size_prepended(data)
            .map_err(|e| CrabError::Corrupt(format!("CPK LZ4 decode: {e}")))?,
        CodecKind::Deflate => {
            let mut dec = DeflateDecoder::new(data);
            let mut out = Vec::with_capacity(raw_len);
            dec.read_to_end(&mut out)?;
            out
        }
        CodecKind::Lzma2 => {
            let mut dec = Lzma2Reader::new(Cursor::new(data), 64 * 1024 * 1024, None);
            let mut out = Vec::with_capacity(raw_len);
            dec.read_to_end(&mut out)?;
            out
        }
        _ => {
            return Err(CrabError::Unsupported(format!(
                "unsupported CPK codec {}",
                codec.label()
            )));
        }
    };
    if bcj_x86 {
        let mut unbcj = Vec::with_capacity(decoded.len());
        let mut r = BcjReader::new_x86(Cursor::new(&decoded), 0);
        r.read_to_end(&mut unbcj)?;
        Ok(unbcj)
    } else {
        Ok(decoded)
    }
}

fn read_header_and_manifest(
    path: &Path,
    password: Option<&str>,
) -> CrabResult<(CpkHeader, CpkManifest)> {
    let mut f = BufReader::new(File::open(path)?);
    let file_len = f.get_ref().metadata()?.len();
    if file_len < 56 {
        return Err(CrabError::Format("file too small to be CPK".into()));
    }
    let mut first8 = [0u8; 8];
    f.read_exact(&mut first8)?;
    let base_offset = if &first8 == CPK_MAGIC {
        0
    } else if let Some(off) = find_cpk_sfx_offset(path)? {
        off
    } else {
        return Err(CrabError::Format("invalid CPK magic".into()));
    };

    f.seek(SeekFrom::Start(base_offset + 8))?;
    let mut hdr_buf = [0u8; 31];
    f.read_exact(&mut hdr_buf)?;
    let flags = u16::from_le_bytes([hdr_buf[0], hdr_buf[1]]);
    let codec = u8_to_codec(hdr_buf[2]);
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&hdr_buf[3..19]);
    let mut nonce_base = [0u8; 12];
    nonce_base.copy_from_slice(&hdr_buf[19..31]);

    // Read footer at end of file: [manifest_offset: u64][manifest_len: u32][manifest_enc: u8][CPKEND01: 8][base_offset: u64] = 29 bytes
    f.seek(SeekFrom::End(-29))?;
    let mut foot = [0u8; 29];
    f.read_exact(&mut foot)?;
    if &foot[13..21] != CPK_END_MAGIC {
        return Err(CrabError::Corrupt("missing CPK end footer".into()));
    }
    let manifest_offset = u64::from_le_bytes(foot[0..8].try_into().unwrap());
    let manifest_len = u32::from_le_bytes(foot[8..12].try_into().unwrap());
    let manifest_encrypted = foot[12] != 0;

    f.seek(SeekFrom::Start(manifest_offset))?;
    let mut m_bytes = vec![0u8; manifest_len as usize];
    f.read_exact(&mut m_bytes)?;

    let plain_manifest = if manifest_encrypted {
        let pw = password
            .filter(|p| !p.is_empty())
            .ok_or_else(|| CrabError::Encrypted("CPK header is encrypted; password required".into()))?;
        let key = derive_key(pw, &salt);
        let nonce = make_nonce(&nonce_base, u64::MAX);
        decrypt_bytes(&key, &nonce, &m_bytes)?
    } else {
        m_bytes
    };

    let manifest: CpkManifest = serde_json::from_slice(&plain_manifest)
        .map_err(|e| CrabError::Corrupt(format!("CPK manifest parse: {e}")))?;

    Ok((
        CpkHeader {
            base_offset,
            flags,
            codec,
            salt,
            nonce_base,
            manifest_offset,
            manifest_len,
            manifest_encrypted,
        },
        manifest,
    ))
}

pub fn inspect_and_list(
    path: &Path,
    password: Option<&str>,
) -> CrabResult<(ArchiveInfo, Vec<ArchiveEntry>)> {
    let file_size = std::fs::metadata(path)?.len();
    let (hdr, manifest) = read_header_and_manifest(path, password)?;
    let _ = (hdr.manifest_offset, hdr.manifest_len, hdr.manifest_encrypted);

    let is_encrypted = (hdr.flags & (FLAG_ENCRYPTED_DATA | FLAG_ENCRYPTED_HEADER)) != 0;
    let entries: Vec<ArchiveEntry> = manifest
        .files
        .iter()
        .enumerate()
        .map(|(i, rec)| {
            let packed = manifest.blocks.get(rec.block_index).and_then(|b| {
                if !manifest.solid {
                    Some(b.comp_len as u64)
                } else {
                    None
                }
            });
            ArchiveEntry {
                index: i,
                path: rec.path.clone(),
                is_dir: rec.is_dir,
                is_symlink: false,
                size: rec.size,
                packed_size: packed,
                crc32: Some(rec.crc32),
                modified_unix: rec.modified_unix,
                method: format!("CPK-{}", hdr.codec.label()),
                encrypted: is_encrypted,
                solid: manifest.solid,
            }
        })
        .collect();

    let (file_count, dir_count, unpacked_total, _) = count_entries(&entries);
    let packed_total: u64 = manifest.blocks.iter().map(|b| b.comp_len as u64).sum();

    let info = ArchiveInfo {
        format: ArchiveFormat::Cpk,
        file_size,
        unpacked_total,
        packed_total,
        file_count,
        dir_count,
        is_solid: manifest.solid,
        is_encrypted,
        has_recovery: (hdr.flags & FLAG_RECOVERY_PARITY) != 0,
        is_multivolume: false,
        sfx_offset: if hdr.base_offset > 0 {
            Some(hdr.base_offset)
        } else {
            None
        },
        comment: manifest.comment,
        notes: vec![format!(
            "Pure-Rust Crabpack Solid format ({} blocks, BLAKE3 verified{})",
            manifest.blocks.len(),
            if (hdr.flags & FLAG_RECOVERY_PARITY) != 0 {
                ", XOR parity recovery"
            } else {
                ""
            }
        )],
    };
    Ok((info, entries))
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
    let total_items = items.len();
    let bytes_total: u64 = items.iter().map(|i| i.size).sum();

    let codec = match opts.level {
        CompressionLevel::Store => CodecKind::Store,
        _ => match opts.cpk_codec {
            CodecKind::Store | CodecKind::Lz4 | CodecKind::Deflate | CodecKind::Lzma2 => {
                opts.cpk_codec
            }
            _ => CodecKind::Lzma2,
        },
    };

    let mut flags = 0u16;
    if opts.solid {
        flags |= FLAG_SOLID;
    }
    if opts.recovery_parity {
        flags |= FLAG_RECOVERY_PARITY;
    }

    let mut salt = [0u8; 16];
    let mut nonce_base = [0u8; 12];
    let derived_key = if let Some(pw) = opts.password.as_deref().filter(|p| !p.is_empty()) {
        flags |= FLAG_ENCRYPTED_DATA;
        if opts.encrypt_headers {
            flags |= FLAG_ENCRYPTED_HEADER;
        }
        // Generate salt & nonce via SHA256 of timestamp + process/stack entropy (pure Rust, no extra RNG crate needed).
        let mut h = Sha256::new();
        h.update(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
                .to_le_bytes(),
        );
        h.update(std::process::id().to_le_bytes());
        h.update(output_path.to_string_lossy().as_bytes());
        let d = h.finalize();
        salt.copy_from_slice(&d[0..16]);
        nonce_base.copy_from_slice(&d[16..28]);
        Some(derive_key(pw, &salt))
    } else {
        None
    };

    // Pack files into bounded chunks for solid+parallel compression.
    struct PendingChunk {
        raw: Vec<u8>,
        records: Vec<(usize, u32)>, // (file_record_idx, offset_in_block)
        has_exec: bool,
    }

    let mut file_records = Vec::with_capacity(items.len());
    let mut chunks: Vec<PendingChunk> = Vec::new();
    let mut cur_raw = Vec::new();
    let mut cur_recs: Vec<(usize, u32)> = Vec::new();
    let mut cur_exec = false;
    let chunk_cap = if codec == CodecKind::Lzma2 {
        if gov.eco_mode {
            4 * 1024 * 1024
        } else if matches!(opts.level, CompressionLevel::Maximum | CompressionLevel::Ultra) {
            32 * 1024 * 1024
        } else {
            16 * 1024 * 1024
        }
    } else {
        gov.solid_chunk_bytes.max(128 * 1024)
    };
    let dict_size = cpk_lzma_dict(opts.level, &gov);

    let mut read_done = 0u64;
    for (idx, item) in items.iter().enumerate() {
        check_cancel(cancel)?;
        emit_progress(
            progress,
            "Reading",
            &item.archive_path,
            idx,
            total_items,
            read_done,
            bytes_total,
            start,
        );
        if item.is_dir {
            file_records.push(CpkFileRecord {
                path: item.archive_path.clone(),
                is_dir: true,
                size: 0,
                crc32: 0,
                modified_unix: item.modified_unix,
                block_index: 0,
                offset_in_block: 0,
            });
            continue;
        }

        let data = std::fs::read(&item.disk_path)?;
        read_done = read_done.saturating_add(data.len() as u64);
        let crc = crc32fast::hash(&data);
        let rec_idx = file_records.len();
        file_records.push(CpkFileRecord {
            path: item.archive_path.clone(),
            is_dir: false,
            size: data.len() as u64,
            crc32: crc,
            modified_unix: item.modified_unix,
            block_index: 0,
            offset_in_block: 0,
        });

        if !opts.solid {
            chunks.push(PendingChunk {
                raw: data,
                records: vec![(rec_idx, 0)],
                has_exec: is_cpk_exec_ext(&item.archive_path),
            });
            continue;
        }

        if !cur_raw.is_empty() && cur_raw.len() + data.len() > chunk_cap {
            chunks.push(PendingChunk {
                raw: std::mem::take(&mut cur_raw),
                records: std::mem::take(&mut cur_recs),
                has_exec: cur_exec,
            });
            cur_exec = false;
        }
        cur_exec |= is_cpk_exec_ext(&item.archive_path);
        let off = cur_raw.len() as u32;
        cur_raw.extend_from_slice(&data);
        cur_recs.push((rec_idx, off));
    }
    if !cur_raw.is_empty() {
        chunks.push(PendingChunk {
            raw: cur_raw,
            records: cur_recs,
            has_exec: cur_exec,
        });
    }

    for (blk_idx, chunk) in chunks.iter().enumerate() {
        for &(rec_idx, off) in &chunk.records {
            file_records[rec_idx].block_index = blk_idx;
            file_records[rec_idx].offset_in_block = off;
        }
    }

    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(gov.max_threads)
        .build()
        .map_err(|e| CrabError::ResourceLimit(format!("rayon pool: {e}")))?;

    let comp_done = Arc::new(AtomicU64::new(0));
    let total_chunks = chunks.len().max(1);
    let compressed_blocks: Vec<CrabResult<(Vec<u8>, u32, [u8; 32], bool)>> = pool.install(|| {
        chunks
            .par_iter()
            .enumerate()
            .map(|(blk_idx, chunk)| {
                check_cancel(cancel)?;
                let use_bcj = codec == CodecKind::Lzma2
                    && opts.level != CompressionLevel::Store
                    && chunk.has_exec;
                let mut comp = compress_chunk(&chunk.raw, codec, opts.level, dict_size, use_bcj)?;
                if let Some(key) = &derived_key {
                    let nonce = make_nonce(&nonce_base, blk_idx as u64);
                    comp = encrypt_bytes(key, &nonce, &comp)?;
                }
                let hash = *blake3::hash(&comp).as_bytes();
                let done_now = comp_done.fetch_add(chunk.raw.len() as u64, Ordering::Relaxed)
                    + chunk.raw.len() as u64;
                emit_progress(
                    progress,
                    "Compressing CPK",
                    &format!("block {}/{}", blk_idx + 1, total_chunks),
                    blk_idx + 1,
                    total_chunks,
                    done_now.min(bytes_total),
                    bytes_total,
                    start,
                );
                Ok((comp, chunk.raw.len() as u64 as u32, hash, use_bcj))
            })
            .collect()
    });

    let mut out = BufWriter::with_capacity(gov.io_buffer_bytes, File::create(output_path)?);
    out.write_all(CPK_MAGIC)?;
    out.write_all(&flags.to_le_bytes())?;
    out.write_all(&[codec_to_u8(codec)])?;
    out.write_all(&salt)?;
    out.write_all(&nonce_base)?;

    let mut block_metas = Vec::with_capacity(compressed_blocks.len());
    let mut parity_buf: Vec<u8> = Vec::new();
    let mut bytes_done = 0u64;

    for (idx, res) in compressed_blocks.into_iter().enumerate() {
        let (comp, raw_len, hash, bcj_x86) = res?;
        let offset = out.stream_position()?;
        out.write_all(&comp)?;
        if opts.recovery_parity {
            if parity_buf.len() < comp.len() {
                parity_buf.resize(comp.len(), 0);
            }
            for (p, &b) in parity_buf.iter_mut().zip(comp.iter()) {
                *p ^= b;
            }
        }
        bytes_done = bytes_done.saturating_add(raw_len as u64);
        emit_progress(
            progress,
            "Writing CPK",
            &format!("block {}/{}", idx + 1, chunks.len()),
            idx + 1,
            chunks.len().max(1),
            bytes_done,
            bytes_total,
            start,
        );
        block_metas.push(CpkBlockMeta {
            offset,
            raw_len,
            comp_len: comp.len() as u32,
            blake3: hash,
            bcj_x86,
        });
    }

    let (parity_offset, parity_len, parity_blake3) = if opts.recovery_parity && !parity_buf.is_empty()
    {
        let off = out.stream_position()?;
        out.write_all(&parity_buf)?;
        let h = *blake3::hash(&parity_buf).as_bytes();
        (Some(off), parity_buf.len() as u32, Some(h))
    } else {
        (None, 0, None)
    };

    let manifest = CpkManifest {
        codec,
        solid: opts.solid,
        comment: opts.comment.clone(),
        blocks: block_metas,
        files: file_records,
        parity_offset,
        parity_len,
        parity_blake3,
    };

    let mut manifest_bytes = serde_json::to_vec(&manifest)
        .map_err(|e| CrabError::Format(format!("CPK manifest encode: {e}")))?;
    let mut manifest_enc = 0u8;
    if let Some(key) = &derived_key
        && opts.encrypt_headers
    {
        let nonce = make_nonce(&nonce_base, u64::MAX);
        manifest_bytes = encrypt_bytes(key, &nonce, &manifest_bytes)?;
        manifest_enc = 1;
    }

    let manifest_offset = out.stream_position()?;
    let manifest_len = manifest_bytes.len() as u32;
    out.write_all(&manifest_bytes)?;
    out.write_all(&manifest_offset.to_le_bytes())?;
    out.write_all(&manifest_len.to_le_bytes())?;
    out.write_all(&[manifest_enc])?;
    out.write_all(CPK_END_MAGIC)?;
    out.write_all(&0u64.to_le_bytes())?; // base_offset = 0 for standalone .cpk
    out.flush()?;

    emit_progress(
        progress,
        "Done",
        "",
        total_items,
        total_items,
        bytes_total,
        bytes_total,
        start,
    );
    Ok(())
}

fn decode_block(
    file: &mut File,
    hdr: &CpkHeader,
    blk: &CpkBlockMeta,
    blk_idx: usize,
    key: Option<&[u8; 32]>,
) -> CrabResult<Vec<u8>> {
    file.seek(SeekFrom::Start(blk.offset))?;
    let mut comp = vec![0u8; blk.comp_len as usize];
    file.read_exact(&mut comp)?;
    let actual_hash = *blake3::hash(&comp).as_bytes();
    if actual_hash != blk.blake3 {
        return Err(CrabError::Corrupt(format!(
            "BLAKE3 mismatch on CPK block {blk_idx}"
        )));
    }
    let plain_comp = if (hdr.flags & FLAG_ENCRYPTED_DATA) != 0 {
        let k = key.ok_or_else(|| CrabError::Encrypted("password required for CPK data".into()))?;
        let nonce = make_nonce(&hdr.nonce_base, blk_idx as u64);
        decrypt_bytes(k, &nonce, &comp)?
    } else {
        comp
    };
    decompress_chunk(&plain_comp, hdr.codec, blk.raw_len as usize, blk.bcj_x86)
}

pub fn extract(
    archive_path: &Path,
    dest_dir: &Path,
    opts: &ExtractOptions,
    progress: Option<&ProgressCallback>,
    cancel: Option<&CancelToken>,
) -> CrabResult<usize> {
    let start = Instant::now();
    let (hdr, manifest) = read_header_and_manifest(archive_path, opts.password.as_deref())?;
    let key = if (hdr.flags & FLAG_ENCRYPTED_DATA) != 0 {
        let pw = opts
            .password
            .as_deref()
            .filter(|p| !p.is_empty())
            .ok_or_else(|| CrabError::Encrypted("password required".into()))?;
        Some(derive_key(pw, &hdr.salt))
    } else {
        None
    };

    let mut file = File::open(archive_path)?;
    let total = manifest.files.len();
    let bytes_total: u64 = manifest.files.iter().map(|f| f.size).sum();
    let mut bytes_done = 0u64;
    let mut extracted = 0usize;

    let mut cached_blk_idx: Option<usize> = None;
    let mut cached_blk_data: Vec<u8> = Vec::new();

    for (idx, rec) in manifest.files.iter().enumerate() {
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

        emit_progress(
            progress,
            "Extracting CPK",
            &rec.path,
            idx,
            total,
            bytes_done,
            bytes_total,
            start,
        );

        if rec.is_dir {
            if opts.full_paths
                && let Some(target) =
                    prepare_extract_target(dest_dir, &rec.path, true, opts.overwrite)?
            {
                std::fs::create_dir_all(target)?;
            }
            continue;
        }

        if cached_blk_idx != Some(rec.block_index) {
            let blk = manifest
                .blocks
                .get(rec.block_index)
                .ok_or_else(|| CrabError::Corrupt("invalid block index".into()))?;
            cached_blk_data = decode_block(&mut file, &hdr, blk, rec.block_index, key.as_ref())?;
            cached_blk_idx = Some(rec.block_index);
        }

        let start_off = rec.offset_in_block as usize;
        let end_off = start_off
            .checked_add(rec.size as usize)
            .ok_or_else(|| CrabError::Corrupt("block slice overflow".into()))?;
        let slice = cached_blk_data
            .get(start_off..end_off)
            .ok_or_else(|| CrabError::Corrupt("block slice out of bounds".into()))?;

        if crc32fast::hash(slice) != rec.crc32 && !opts.keep_broken {
            return Err(CrabError::Corrupt(format!(
                "CRC32 mismatch on '{}'",
                rec.path
            )));
        }

        let Some(target) =
            prepare_extract_target(dest_dir, &rec.path, opts.full_paths, opts.overwrite)?
        else {
            continue;
        };
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&target, slice)?;
        bytes_done = bytes_done.saturating_add(rec.size);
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
    password: Option<&str>,
    progress: Option<&ProgressCallback>,
    cancel: Option<&CancelToken>,
) -> CrabResult<TestReport> {
    let start = Instant::now();
    let (hdr, manifest) = read_header_and_manifest(archive_path, password)?;
    let key = if (hdr.flags & FLAG_ENCRYPTED_DATA) != 0 {
        let pw = password
            .filter(|p| !p.is_empty())
            .ok_or_else(|| CrabError::Encrypted("password required".into()))?;
        Some(derive_key(pw, &hdr.salt))
    } else {
        None
    };

    let mut file = File::open(archive_path)?;
    let mut failed = Vec::new();
    let mut verified = 0usize;
    let total = manifest.files.len();

    let mut cached_blk_idx: Option<usize> = None;
    let mut cached_blk_data: Vec<u8> = Vec::new();

    for (idx, rec) in manifest.files.iter().enumerate() {
        check_cancel(cancel)?;
        emit_progress(
            progress,
            "Testing CPK",
            &rec.path,
            idx,
            total,
            idx as u64,
            total as u64,
            start,
        );
        if rec.is_dir {
            verified += 1;
            continue;
        }
        if cached_blk_idx != Some(rec.block_index) {
            let Some(blk) = manifest.blocks.get(rec.block_index) else {
                failed.push((rec.path.clone(), "missing block".into()));
                continue;
            };
            match decode_block(&mut file, &hdr, blk, rec.block_index, key.as_ref()) {
                Ok(data) => {
                    cached_blk_data = data;
                    cached_blk_idx = Some(rec.block_index);
                }
                Err(e) => {
                    failed.push((rec.path.clone(), e.to_string()));
                    continue;
                }
            }
        }
        let s = rec.offset_in_block as usize;
        let e = s + rec.size as usize;
        match cached_blk_data.get(s..e) {
            Some(slice) if crc32fast::hash(slice) == rec.crc32 => verified += 1,
            Some(_) => failed.push((rec.path.clone(), "CRC32 mismatch".into())),
            None => failed.push((rec.path.clone(), "slice out of bounds".into())),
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
    let (hdr, manifest) = read_header_and_manifest(archive_path, opts.password.as_deref())?;
    let key = if (hdr.flags & FLAG_ENCRYPTED_DATA) != 0 {
        let pw = opts
            .password
            .as_deref()
            .filter(|p| !p.is_empty())
            .ok_or_else(|| CrabError::Encrypted("password required".into()))?;
        Some(derive_key(pw, &hdr.salt))
    } else {
        None
    };

    let mut file = File::open(archive_path)?;
    let mut matches = Vec::new();
    let mut cached_blk_idx: Option<usize> = None;
    let mut cached_blk_data: Vec<u8> = Vec::new();

    for rec in &manifest.files {
        check_cancel(cancel)?;
        if matches.len() >= opts.max_matches {
            break;
        }
        if rec.is_dir {
            continue;
        }
        if cached_blk_idx != Some(rec.block_index) {
            let blk = manifest
                .blocks
                .get(rec.block_index)
                .ok_or_else(|| CrabError::Corrupt("missing block".into()))?;
            cached_blk_data = decode_block(&mut file, &hdr, blk, rec.block_index, key.as_ref())?;
            cached_blk_idx = Some(rec.block_index);
        }
        let s = rec.offset_in_block as usize;
        let e = s + rec.size as usize;
        if let Some(slice) = cached_blk_data.get(s..e) {
            let mut cur = Cursor::new(slice);
            search_stream_for_query(&rec.path, &mut cur, opts, &gov, cancel, &mut matches)?;
        }
    }
    Ok(matches)
}
