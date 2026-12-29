use std::path::Path;

/// Priority order modeled after WinRAR's `RarFiles.lst`:
/// 1. Small/metadata/text/docs/source code grouped by extension (high solid gain)
/// 2. Executables/binaries/uncompressed media
/// 3. Default unmatched files (`$default`)
/// 4. Already-compressed media/archives placed last so they don't pollute solid dictionaries
const PRIORITY_GROUPS: &[&[&str]] = &[
    &["diz", "ion", "nfo", "txt", "md", "rst", "log", "csv", "tsv"],
    &["htm", "html", "css", "js", "ts", "json", "toml", "yaml", "yml", "xml", "svg"],
    &["rs", "c", "h", "cpp", "hpp", "py", "java", "go", "asm", "ini", "cfg", "bat", "ps1", "sh"],
    &["doc", "rtf", "sql", "pdb", "map"],
    &["exe", "dll", "sys", "drv", "lib", "obj", "bin", "bmp", "wav", "ico"],
];

const INCOMPRESSIBLE_TAIL: &[&str] = &[
    "mp3", "mp4", "m4a", "mov", "avi", "mkv", "wmv", "wma", "flac", "ogg", "opus", "webm",
    "png", "jpg", "jpeg", "gif", "webp", "avif", "heif", "jxl",
    "zip", "7z", "rar", "gz", "bz2", "xz", "zst", "zstd", "cab", "cpk", "pdf", "jar",
];

/// Returns a sort key `(group_rank, extension, normalized_path)` for solid archiving.
pub fn solid_order_key(rel_path: &str) -> (u8, String, String) {
    let ext = Path::new(rel_path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    for (idx, group) in PRIORITY_GROUPS.iter().enumerate() {
        if group.contains(&ext.as_str()) {
            return (idx as u8, ext, rel_path.to_ascii_lowercase());
        }
    }
    if INCOMPRESSIBLE_TAIL.contains(&ext.as_str()) {
        return (200, ext, rel_path.to_ascii_lowercase());
    }
    // $default tier
    (100, ext, rel_path.to_ascii_lowercase())
}
