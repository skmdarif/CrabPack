use crate::error::{CrabError, CrabResult};
use crate::formats::{
    ar_fmt, cab_fmt, cpk_fmt, detect_archive_format, iso_fmt, lha_fmt, rar_fmt, sevenz_fmt,
    tar_fmt, zip_fmt,
};
use crate::security::ResourceGovernor;
use crate::types::{
    ArchiveEntry, ArchiveFormat, ArchiveInfo, BenchmarkReport, CancelToken, CompressionLevel,
    CreateOptions, ExtractOptions, OverwritePolicy, ProgressCallback, SearchMatch, SearchOptions,
    TestReport,
};
use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use rayon::prelude::*;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

pub fn inspect_and_list(
    archive_path: &Path,
    password: Option<&str>,
) -> CrabResult<(ArchiveInfo, Vec<ArchiveEntry>)> {
    let fmt = detect_archive_format(archive_path)?;
    match fmt {
        ArchiveFormat::Zip => zip_fmt::inspect_and_list(archive_path),
        ArchiveFormat::SevenZ => sevenz_fmt::inspect_and_list(archive_path, password),
        ArchiveFormat::Cpk => cpk_fmt::inspect_and_list(archive_path, password),
        ArchiveFormat::Cab => cab_fmt::inspect_and_list(archive_path),
        ArchiveFormat::Iso => iso_fmt::inspect_and_list(archive_path),
        ArchiveFormat::Lha => lha_fmt::inspect_and_list(archive_path),
        ArchiveFormat::Ar => ar_fmt::inspect_and_list(archive_path),
        ArchiveFormat::Tar
        | ArchiveFormat::TarGz
        | ArchiveFormat::TarBz2
        | ArchiveFormat::TarXz
        | ArchiveFormat::TarZst
        | ArchiveFormat::TarLz4
        | ArchiveFormat::TarLzma
        | ArchiveFormat::Gz
        | ArchiveFormat::Bz2
        | ArchiveFormat::Xz
        | ArchiveFormat::Zst
        | ArchiveFormat::Lz4
        | ArchiveFormat::Lzma => tar_fmt::inspect_and_list(archive_path, fmt),
        ArchiveFormat::Rar | ArchiveFormat::RarSfx => rar_fmt::inspect_and_list(archive_path),
        ArchiveFormat::Unknown => Err(CrabError::Unsupported(format!(
            "unrecognized archive format for '{}'",
            archive_path.display()
        ))),
    }
}

pub fn extract_archive(
    archive_path: &Path,
    dest_dir: &Path,
    opts: &ExtractOptions,
    progress: Option<&ProgressCallback>,
    cancel: Option<&CancelToken>,
) -> CrabResult<usize> {
    let fmt = detect_archive_format(archive_path)?;
    match fmt {
        ArchiveFormat::Zip => zip_fmt::extract(archive_path, dest_dir, opts, progress, cancel),
        ArchiveFormat::SevenZ => sevenz_fmt::extract(archive_path, dest_dir, opts, progress, cancel),
        ArchiveFormat::Cpk => cpk_fmt::extract(archive_path, dest_dir, opts, progress, cancel),
        ArchiveFormat::Cab => cab_fmt::extract(archive_path, dest_dir, opts, progress, cancel),
        ArchiveFormat::Iso => iso_fmt::extract(archive_path, dest_dir, opts, progress, cancel),
        ArchiveFormat::Lha => lha_fmt::extract(archive_path, dest_dir, opts, progress, cancel),
        ArchiveFormat::Ar => ar_fmt::extract(archive_path, dest_dir, opts, progress, cancel),
        ArchiveFormat::Tar
        | ArchiveFormat::TarGz
        | ArchiveFormat::TarBz2
        | ArchiveFormat::TarXz
        | ArchiveFormat::TarZst
        | ArchiveFormat::TarLz4
        | ArchiveFormat::TarLzma
        | ArchiveFormat::Gz
        | ArchiveFormat::Bz2
        | ArchiveFormat::Xz
        | ArchiveFormat::Zst
        | ArchiveFormat::Lz4
        | ArchiveFormat::Lzma => {
            tar_fmt::extract(archive_path, dest_dir, fmt, opts, progress, cancel)
        }
        ArchiveFormat::Rar | ArchiveFormat::RarSfx => {
            rar_fmt::extract(archive_path, dest_dir, opts, progress, cancel)
        }
        ArchiveFormat::Unknown => Err(CrabError::Unsupported(format!(
            "unrecognized archive format for '{}'",
            archive_path.display()
        ))),
    }
}

pub fn create_archive(
    inputs: &[PathBuf],
    output_path: &Path,
    opts: &CreateOptions,
    progress: Option<&ProgressCallback>,
    cancel: Option<&CancelToken>,
) -> CrabResult<()> {
    match opts.format {
        ArchiveFormat::Zip => zip_fmt::create(inputs, output_path, opts, progress, cancel),
        ArchiveFormat::SevenZ => sevenz_fmt::create(inputs, output_path, opts, progress, cancel),
        ArchiveFormat::Cpk => cpk_fmt::create(inputs, output_path, opts, progress, cancel),
        ArchiveFormat::Cab => cab_fmt::create(inputs, output_path, opts, progress, cancel),
        ArchiveFormat::Tar
        | ArchiveFormat::TarGz
        | ArchiveFormat::TarXz
        | ArchiveFormat::TarLz4 => tar_fmt::create(inputs, output_path, opts, progress, cancel),
        other => Err(CrabError::Unsupported(format!(
            "creating {} archives is not supported",
            other.display_name()
        ))),
    }
}

pub fn test_archive(
    archive_path: &Path,
    password: Option<&str>,
    progress: Option<&ProgressCallback>,
    cancel: Option<&CancelToken>,
) -> CrabResult<TestReport> {
    let fmt = detect_archive_format(archive_path)?;
    match fmt {
        ArchiveFormat::Zip => zip_fmt::test(archive_path, password, progress, cancel),
        ArchiveFormat::SevenZ => sevenz_fmt::test(archive_path, password, progress, cancel),
        ArchiveFormat::Cpk => cpk_fmt::test(archive_path, password, progress, cancel),
        ArchiveFormat::Cab => cab_fmt::test(archive_path, progress, cancel),
        ArchiveFormat::Iso => iso_fmt::test(archive_path, progress, cancel),
        ArchiveFormat::Lha => lha_fmt::test(archive_path, progress, cancel),
        ArchiveFormat::Ar => ar_fmt::test(archive_path, progress, cancel),
        ArchiveFormat::Tar
        | ArchiveFormat::TarGz
        | ArchiveFormat::TarBz2
        | ArchiveFormat::TarXz
        | ArchiveFormat::TarZst
        | ArchiveFormat::TarLz4
        | ArchiveFormat::TarLzma
        | ArchiveFormat::Gz
        | ArchiveFormat::Bz2
        | ArchiveFormat::Xz
        | ArchiveFormat::Zst
        | ArchiveFormat::Lz4
        | ArchiveFormat::Lzma => tar_fmt::test(archive_path, fmt, progress, cancel),
        ArchiveFormat::Rar | ArchiveFormat::RarSfx => {
            rar_fmt::test(archive_path, progress, cancel)
        }
        ArchiveFormat::Unknown => Err(CrabError::Unsupported(format!(
            "unrecognized archive format for '{}'",
            archive_path.display()
        ))),
    }
}

pub fn search_archive(
    archive_path: &Path,
    opts: &SearchOptions,
    cancel: Option<&CancelToken>,
) -> CrabResult<Vec<SearchMatch>> {
    let fmt = detect_archive_format(archive_path)?;
    match fmt {
        ArchiveFormat::Zip => zip_fmt::search(archive_path, opts, cancel),
        ArchiveFormat::SevenZ => sevenz_fmt::search(archive_path, opts, cancel),
        ArchiveFormat::Cpk => cpk_fmt::search(archive_path, opts, cancel),
        ArchiveFormat::Cab => cab_fmt::search(archive_path, opts, cancel),
        ArchiveFormat::Iso => iso_fmt::search(archive_path, opts, cancel),
        ArchiveFormat::Lha => lha_fmt::search(archive_path, opts, cancel),
        ArchiveFormat::Ar => ar_fmt::search(archive_path, opts, cancel),
        ArchiveFormat::Tar
        | ArchiveFormat::TarGz
        | ArchiveFormat::TarBz2
        | ArchiveFormat::TarXz
        | ArchiveFormat::TarZst
        | ArchiveFormat::TarLz4
        | ArchiveFormat::TarLzma
        | ArchiveFormat::Gz
        | ArchiveFormat::Bz2
        | ArchiveFormat::Xz
        | ArchiveFormat::Zst
        | ArchiveFormat::Lz4
        | ArchiveFormat::Lzma => tar_fmt::search(archive_path, fmt, opts, cancel),
        ArchiveFormat::Rar | ArchiveFormat::RarSfx => {
            rar_fmt::search(archive_path, opts, cancel)
        }
        ArchiveFormat::Unknown => Err(CrabError::Unsupported("unrecognized format".into())),
    }
}

/// Converts an extractable archive to another supported format via an isolated temp staging directory.
pub fn convert_archive(
    src_archive: &Path,
    dest_archive: &Path,
    src_password: Option<&str>,
    create_opts: &CreateOptions,
    progress: Option<&ProgressCallback>,
    cancel: Option<&CancelToken>,
) -> CrabResult<()> {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let stage = std::env::temp_dir().join(format!("crabpack_conv_{}_{}", std::process::id(), nonce));
    std::fs::create_dir_all(&stage)?;

    let ext_opts = ExtractOptions {
        password: src_password.map(str::to_string),
        overwrite: OverwritePolicy::Overwrite,
        full_paths: true,
        keep_broken: false,
        selected_entries: None,
        max_total_bytes: None,
        eco_mode: create_opts.eco_mode,
    };

    let res = (|| -> CrabResult<()> {
        extract_archive(src_archive, &stage, &ext_opts, progress, cancel)?;
        let mut inputs = Vec::new();
        for entry in std::fs::read_dir(&stage)? {
            inputs.push(entry?.path());
        }
        create_archive(&inputs, dest_archive, create_opts, progress, cancel)?;
        Ok(())
    })();

    let _ = std::fs::remove_dir_all(&stage);
    res
}

/// Pure-Rust single-thread + multi-thread compression/decompression benchmark
/// (equivalent to WinRAR's `CMDWNDBENCH`).
pub fn run_benchmark(eco_mode: bool, thread_override: Option<usize>) -> CrabResult<BenchmarkReport> {
    let gov = ResourceGovernor::detect(eco_mode, thread_override);
    let chunk_size = if gov.eco_mode { 2 * 1024 * 1024 } else { 4 * 1024 * 1024 };

    // Build deterministic mixed text+binary corpus (~pseudo-realistic workload).
    let mut corpus = Vec::with_capacity(chunk_size);
    let seed = b"Crabpack-Rust-Archive-Engine-Benchmark-Line-0123456789ABCDEF-";
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    while corpus.len() < chunk_size {
        corpus.extend_from_slice(seed);
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        corpus.extend_from_slice(&state.to_le_bytes());
    }
    corpus.truncate(chunk_size);

    // Single-threaded Deflate (zlib-rs)
    let t0 = Instant::now();
    let mut enc = DeflateEncoder::new(Vec::with_capacity(chunk_size / 2), Compression::new(6));
    enc.write_all(&corpus)?;
    let compressed = enc.finish()?;
    let single_comp_sec = t0.elapsed().as_secs_f64().max(0.0001);

    let t1 = Instant::now();
    let mut dec = DeflateDecoder::new(compressed.as_slice());
    let mut decompressed = Vec::with_capacity(chunk_size);
    dec.read_to_end(&mut decompressed)?;
    let single_dec_sec = t1.elapsed().as_secs_f64().max(0.0001);

    let ratio_percent = (compressed.len() as f64 / corpus.len() as f64) * 100.0;
    let mb = corpus.len() as f64 / (1024.0 * 1024.0);

    // Multi-threaded run across `gov.max_threads`
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(gov.max_threads)
        .build()
        .map_err(|e| CrabError::ResourceLimit(format!("rayon pool: {e}")))?;

    let n = gov.max_threads;
    let t2 = Instant::now();
    let blocks: Vec<Vec<u8>> = pool.install(|| {
        (0..n)
            .into_par_iter()
            .map(|_| {
                let mut e = DeflateEncoder::new(Vec::with_capacity(chunk_size / 2), Compression::new(6));
                let _ = e.write_all(&corpus);
                e.finish().unwrap_or_default()
            })
            .collect()
    });
    let multi_comp_sec = t2.elapsed().as_secs_f64().max(0.0001);

    let t3 = Instant::now();
    pool.install(|| {
        blocks.par_iter().for_each(|b| {
            let mut d = DeflateDecoder::new(b.as_slice());
            let mut out = Vec::with_capacity(chunk_size);
            let _ = d.read_to_end(&mut out);
        });
    });
    let multi_dec_sec = t3.elapsed().as_secs_f64().max(0.0001);

    let total_mb = mb * n as f64;
    Ok(BenchmarkReport {
        threads_used: gov.max_threads,
        total_ram_mb: gov.total_ram_mb,
        eco_mode: gov.eco_mode,
        single_compress_mbps: mb / single_comp_sec,
        single_decompress_mbps: mb / single_dec_sec,
        multi_compress_mbps: total_mb / multi_comp_sec,
        multi_decompress_mbps: total_mb / multi_dec_sec,
        ratio_percent,
    })
}

pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut val = bytes as f64;
    let mut idx = 0usize;
    while val >= 1024.0 && idx + 1 < UNITS.len() {
        val /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{bytes} B")
    } else {
        format!("{val:.2} {}", UNITS[idx])
    }
}

pub fn default_output_for_inputs(inputs: &[PathBuf], format: ArchiveFormat) -> PathBuf {
    let first = inputs.first().map(PathBuf::as_path).unwrap_or_else(|| Path::new("archive"));
    let stem = first
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("archive");
    let parent = first.parent().unwrap_or_else(|| Path::new("."));
    parent.join(format!("{stem}.{}", format.default_extension()))
}

pub fn validate_level_preset(level: CompressionLevel) -> CompressionLevel {
    level
}
