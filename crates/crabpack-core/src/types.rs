use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Supported archive and compressed stream formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ArchiveFormat {
    Zip,
    SevenZ,
    Cpk,
    Cab,
    Iso,
    Lha,
    Ar,
    Tar,
    TarGz,
    TarBz2,
    TarXz,
    TarZst,
    TarLz4,
    TarLzma,
    Gz,
    Bz2,
    Xz,
    Zst,
    Lz4,
    Lzma,
    Rar,
    RarSfx,
    Unknown,
}

impl ArchiveFormat {
    pub fn display_name(self) -> &'static str {
        match self {
            Self::Zip => "ZIP",
            Self::SevenZ => "7z",
            Self::Cpk => "CPK (Crabpack Solid)",
            Self::Cab => "CAB (Windows Cabinet)",
            Self::Iso => "ISO (ISO-9660)",
            Self::Lha => "LHA / LZH",
            Self::Ar => "AR / DEB",
            Self::Tar => "TAR",
            Self::TarGz => "TAR.GZ",
            Self::TarBz2 => "TAR.BZ2",
            Self::TarXz => "TAR.XZ",
            Self::TarZst => "TAR.ZST",
            Self::TarLz4 => "TAR.LZ4",
            Self::TarLzma => "TAR.LZMA",
            Self::Gz => "GZIP",
            Self::Bz2 => "BZIP2",
            Self::Xz => "XZ",
            Self::Zst => "ZSTD",
            Self::Lz4 => "LZ4",
            Self::Lzma => "LZMA",
            Self::Rar => "RAR",
            Self::RarSfx => "RAR SFX (Self-Extracting)",
            Self::Unknown => "Unknown",
        }
    }

    pub fn default_extension(self) -> &'static str {
        match self {
            Self::Zip => "zip",
            Self::SevenZ => "7z",
            Self::Cpk => "cpk",
            Self::Cab => "cab",
            Self::Iso => "iso",
            Self::Lha => "lzh",
            Self::Ar => "ar",
            Self::Tar => "tar",
            Self::TarGz => "tar.gz",
            Self::TarBz2 => "tar.bz2",
            Self::TarXz => "tar.xz",
            Self::TarZst => "tar.zst",
            Self::TarLz4 => "tar.lz4",
            Self::TarLzma => "tar.lzma",
            Self::Gz => "gz",
            Self::Bz2 => "bz2",
            Self::Xz => "xz",
            Self::Zst => "zst",
            Self::Lz4 => "lz4",
            Self::Lzma => "lzma",
            Self::Rar => "rar",
            Self::RarSfx => "exe",
            Self::Unknown => "",
        }
    }

    pub fn can_create(self) -> bool {
        matches!(
            self,
            Self::Zip | Self::SevenZ | Self::Cpk | Self::Cab | Self::Tar | Self::TarGz | Self::TarXz | Self::TarLz4
        )
    }

    pub fn can_extract(self) -> bool {
        matches!(
            self,
            Self::Zip
                | Self::SevenZ
                | Self::Cpk
                | Self::Cab
                | Self::Iso
                | Self::Lha
                | Self::Ar
                | Self::Tar
                | Self::TarGz
                | Self::TarBz2
                | Self::TarXz
                | Self::TarZst
                | Self::TarLz4
                | Self::TarLzma
                | Self::Gz
                | Self::Bz2
                | Self::Xz
                | Self::Zst
                | Self::Lz4
                | Self::Lzma
                | Self::Rar
                | Self::RarSfx
        )
    }

    /// Detects archive format from filename/extension (covering WinRAR-compatible aliases).
    pub fn from_path(path: &Path) -> Self {
        let lower = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
            return Self::TarGz;
        }
        if lower.ends_with(".tar.bz2") || lower.ends_with(".tbz2") || lower.ends_with(".tbz") {
            return Self::TarBz2;
        }
        if lower.ends_with(".tar.xz") || lower.ends_with(".txz") {
            return Self::TarXz;
        }
        if lower.ends_with(".tar.zst") || lower.ends_with(".tzst") {
            return Self::TarZst;
        }
        if lower.ends_with(".tar.lz4") || lower.ends_with(".tlz4") {
            return Self::TarLz4;
        }
        if lower.ends_with(".tar.lzma") || lower.ends_with(".tlz") {
            return Self::TarLzma;
        }
        match path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .as_deref()
        {
            Some("zip")
            | Some("zipx")
            | Some("cbz")
            | Some("msix")
            | Some("appx")
            | Some("apk")
            | Some("aab")
            | Some("ipa")
            | Some("jar")
            | Some("war")
            | Some("ear")
            | Some("epub")
            | Some("docx")
            | Some("xlsx")
            | Some("pptx")
            | Some("odt")
            | Some("ods")
            | Some("odp")
            | Some("nupkg")
            | Some("whl")
            | Some("xpi")
            | Some("crx")
            | Some("vsix") => Self::Zip,
            Some("7z") | Some("cb7") => Self::SevenZ,
            Some("cpk") => Self::Cpk,
            Some("cab") => Self::Cab,
            Some("iso") | Some("img") => Self::Iso,
            Some("lzh") | Some("lha") => Self::Lha,
            Some("ar") | Some("a") | Some("deb") => Self::Ar,
            Some("tar") | Some("cbt") => Self::Tar,
            Some("gz") => Self::Gz,
            Some("bz2") => Self::Bz2,
            Some("xz") => Self::Xz,
            Some("lzma") => Self::Lzma,
            Some("zst") | Some("zstd") => Self::Zst,
            Some("lz4") => Self::Lz4,
            Some("rar") | Some("cbr") | Some("rev") => Self::Rar,
            Some("exe") => Self::RarSfx,
            _ => Self::Unknown,
        }
    }

    /// Detects archive format from header magic bytes (with path fallback for compound types).
    pub fn detect(path: &Path, header: &[u8]) -> Self {
        if header.len() >= 8 && &header[..8] == b"CRABPK\x01\x00" {
            return Self::Cpk;
        }
        if header.len() >= 6 && &header[..6] == b"7z\xbc\xaf\x27\x1c" {
            return Self::SevenZ;
        }
        if header.len() >= 4
            && (header.starts_with(b"PK\x03\x04")
                || header.starts_with(b"PK\x05\x06")
                || header.starts_with(b"PK\x03\x06"))
        {
            return Self::Zip;
        }
        if header.len() >= 4 && header.starts_with(b"MSCF") {
            return Self::Cab;
        }
        if header.len() >= 8 && header.starts_with(b"!<arch>\n") {
            return Self::Ar;
        }
        if header.len() >= 7
            && (header.starts_with(b"Rar!\x1a\x07\x00") || header.starts_with(b"Rar!\x1a\x07\x01"))
        {
            return Self::Rar;
        }
        if header.len() >= 7 && (header[2..].starts_with(b"-lh") || header[2..].starts_with(b"-lz") || header[2..].starts_with(b"-pm")) {
            return Self::Lha;
        }
        if header.len() >= 6 && header.starts_with(b"\xfd7zXZ\x00") {
            let ext = Self::from_path(path);
            return if ext == Self::TarXz { Self::TarXz } else { Self::Xz };
        }
        if header.len() >= 4 && header.starts_with(b"\x28\xb5\x2f\xfd") {
            let ext = Self::from_path(path);
            return if ext == Self::TarZst { Self::TarZst } else { Self::Zst };
        }
        if header.len() >= 4 && header.starts_with(b"\x04\x22\x4d\x18") {
            let ext = Self::from_path(path);
            return if ext == Self::TarLz4 { Self::TarLz4 } else { Self::Lz4 };
        }
        if header.len() >= 3 && header.starts_with(b"BZh") {
            let ext = Self::from_path(path);
            return if ext == Self::TarBz2 { Self::TarBz2 } else { Self::Bz2 };
        }
        if header.len() >= 2 && header[0] == 0x1f && header[1] == 0x8b {
            let ext = Self::from_path(path);
            return if ext == Self::TarGz { Self::TarGz } else { Self::Gz };
        }
        if header.len() >= 265 && &header[257..262] == b"ustar" {
            return Self::Tar;
        }
        if header.len() >= 2 && &header[..2] == b"MZ" {
            return Self::RarSfx;
        }
        Self::from_path(path)
    }
}

/// Compression strength presets analogous to WinRAR's Store..Best.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CompressionLevel {
    Store,
    Fastest,
    Fast,
    Normal,
    Maximum,
    Ultra,
}

impl CompressionLevel {
    pub fn label(self) -> &'static str {
        match self {
            Self::Store => "Store (0 - No Compression)",
            Self::Fastest => "Fastest (1 - Low-Spec Friendly)",
            Self::Fast => "Fast (2)",
            Self::Normal => "Normal (3 - Balanced)",
            Self::Maximum => "Maximum (4)",
            Self::Ultra => "Ultra (5 - Highest Ratio)",
        }
    }

    pub fn zip_level(self) -> i64 {
        match self {
            Self::Store => 0,
            Self::Fastest => 1,
            Self::Fast => 3,
            Self::Normal => 6,
            Self::Maximum => 8,
            Self::Ultra => 9,
        }
    }

    pub fn lzma_preset(self) -> u32 {
        match self {
            Self::Store => 0,
            Self::Fastest => 1,
            Self::Fast => 3,
            Self::Normal => 5,
            Self::Maximum => 7,
            Self::Ultra => 9,
        }
    }
}

/// Codec used by CPK or reported per entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CodecKind {
    Store,
    Deflate,
    Lz4,
    Lzma,
    Lzma2,
    Brotli,
    Ppmd,
    Bzip2,
    Zstd,
    Rar,
    Unknown,
}

impl CodecKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Store => "Store",
            Self::Deflate => "Deflate",
            Self::Lz4 => "LZ4",
            Self::Lzma => "LZMA",
            Self::Lzma2 => "LZMA2",
            Self::Brotli => "Brotli",
            Self::Ppmd => "PPMd",
            Self::Bzip2 => "BZip2",
            Self::Zstd => "Zstd",
            Self::Rar => "RAR",
            Self::Unknown => "Unknown",
        }
    }
}

/// Single entry inside an archive.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveEntry {
    pub index: usize,
    pub path: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub size: u64,
    pub packed_size: Option<u64>,
    pub crc32: Option<u32>,
    pub modified_unix: Option<i64>,
    pub method: String,
    pub encrypted: bool,
    pub solid: bool,
}

/// High-level summary and security metadata of an archive.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveInfo {
    pub format: ArchiveFormat,
    pub file_size: u64,
    pub unpacked_total: u64,
    pub packed_total: u64,
    pub file_count: usize,
    pub dir_count: usize,
    pub is_solid: bool,
    pub is_encrypted: bool,
    pub has_recovery: bool,
    pub is_multivolume: bool,
    pub sfx_offset: Option<u64>,
    pub comment: Option<String>,
    pub notes: Vec<String>,
}

impl ArchiveInfo {
    pub fn compression_ratio(&self) -> f64 {
        if self.unpacked_total == 0 {
            100.0
        } else {
            (self.packed_total as f64 / self.unpacked_total as f64) * 100.0
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverwritePolicy {
    Overwrite,
    Skip,
    Rename,
}

/// Progress update emitted during compression, extraction, testing, or search.
#[derive(Debug, Clone)]
pub struct ProgressUpdate {
    pub stage: String,
    pub current_item: String,
    pub items_done: usize,
    pub items_total: usize,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub speed_bps: f64,
    pub elapsed_secs: f64,
    pub eta_secs: Option<f64>,
}

pub type ProgressCallback = Arc<dyn Fn(ProgressUpdate) + Send + Sync>;

/// Thread-safe cancellation token.
#[derive(Debug, Clone, Default)]
pub struct CancelToken(pub Arc<AtomicBool>);

impl CancelToken {
    pub fn new() -> Self {
        Self(Arc::new(AtomicBool::new(false)))
    }
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

#[derive(Debug, Clone)]
pub struct CreateOptions {
    pub format: ArchiveFormat,
    pub level: CompressionLevel,
    pub cpk_codec: CodecKind,
    pub solid: bool,
    pub smart_order: bool,
    pub password: Option<String>,
    pub encrypt_headers: bool,
    pub recovery_parity: bool,
    pub comment: Option<String>,
    pub threads: Option<usize>,
    pub eco_mode: bool,
    pub exclude_patterns: Vec<String>,
}

impl Default for CreateOptions {
    fn default() -> Self {
        Self {
            format: ArchiveFormat::SevenZ,
            level: CompressionLevel::Normal,
            cpk_codec: CodecKind::Lzma2,
            solid: true,
            smart_order: true,
            password: None,
            encrypt_headers: false,
            recovery_parity: false,
            comment: None,
            threads: None,
            eco_mode: false,
            exclude_patterns: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ExtractOptions {
    pub password: Option<String>,
    pub overwrite: OverwritePolicy,
    pub full_paths: bool,
    pub keep_broken: bool,
    pub selected_entries: Option<Vec<String>>,
    pub max_total_bytes: Option<u64>,
    pub eco_mode: bool,
}

impl Default for ExtractOptions {
    fn default() -> Self {
        Self {
            password: None,
            overwrite: OverwritePolicy::Overwrite,
            full_paths: true,
            keep_broken: false,
            selected_entries: None,
            max_total_bytes: None,
            eco_mode: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SearchOptions {
    pub query: String,
    pub case_sensitive: bool,
    pub hex_mode: bool,
    pub password: Option<String>,
    pub max_matches: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchMatch {
    pub entry_path: String,
    pub offset: u64,
    pub preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestReport {
    pub total_entries: usize,
    pub verified_entries: usize,
    pub failed_entries: Vec<(String, String)>,
    pub elapsed_ms: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkReport {
    pub threads_used: usize,
    pub total_ram_mb: u64,
    pub eco_mode: bool,
    pub single_compress_mbps: f64,
    pub single_decompress_mbps: f64,
    pub multi_compress_mbps: f64,
    pub multi_decompress_mbps: f64,
    pub ratio_percent: f64,
}
