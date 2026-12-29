use clap::{Parser, Subcommand, ValueEnum};
use crabpack_core::{
    ArchiveFormat, CancelToken, CodecKind, CompressionLevel, CreateOptions, ExtractOptions,
    OverwritePolicy, ProgressCallback, SearchOptions, convert_archive, create_archive,
    extract_archive, format_bytes, inspect_and_list, run_benchmark, search_archive, test_archive,
};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Parser)]
#[command(
    name = "crabpack",
    version,
    about = "Crabpack — Pure-Rust High-Performance Archiver (Low-Spec Optimized)"
)]
struct Cli {
    /// Emit machine-readable JSON output where supported
    #[arg(long, global = true)]
    json: bool,

    /// Force Eco / Low-Spec mode (caps threads and memory buffers)
    #[arg(long, global = true)]
    eco: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum LevelArg {
    Store,
    Fastest,
    Fast,
    Normal,
    Max,
    Ultra,
}

impl From<LevelArg> for CompressionLevel {
    fn from(value: LevelArg) -> Self {
        match value {
            LevelArg::Store => CompressionLevel::Store,
            LevelArg::Fastest => CompressionLevel::Fastest,
            LevelArg::Fast => CompressionLevel::Fast,
            LevelArg::Normal => CompressionLevel::Normal,
            LevelArg::Max => CompressionLevel::Maximum,
            LevelArg::Ultra => CompressionLevel::Ultra,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum CodecArg {
    Store,
    Lz4,
    Deflate,
    Lzma2,
}

impl From<CodecArg> for CodecKind {
    fn from(value: CodecArg) -> Self {
        match value {
            CodecArg::Store => CodecKind::Store,
            CodecArg::Lz4 => CodecKind::Lz4,
            CodecArg::Deflate => CodecKind::Deflate,
            CodecArg::Lzma2 => CodecKind::Lzma2,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum OverwriteArg {
    Overwrite,
    Skip,
    Rename,
}

impl From<OverwriteArg> for OverwritePolicy {
    fn from(value: OverwriteArg) -> Self {
        match value {
            OverwriteArg::Overwrite => OverwritePolicy::Overwrite,
            OverwriteArg::Skip => OverwritePolicy::Skip,
            OverwriteArg::Rename => OverwritePolicy::Rename,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Add files/directories to a new archive (.7z, .zip, .cpk, .cab, .tar, .tar.gz, .tar.xz, .tar.lz4)
    #[command(visible_alias = "pack")]
    A {
        archive: PathBuf,
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        #[arg(short = 'l', long, value_enum, default_value_t = LevelArg::Normal)]
        level: LevelArg,
        #[arg(long, value_enum, default_value_t = CodecArg::Lzma2)]
        codec: CodecArg,
        #[arg(short = 's', long, default_value_t = true)]
        solid: bool,
        #[arg(long)]
        no_solid: bool,
        #[arg(short = 'p', long)]
        password: Option<String>,
        #[arg(long)]
        encrypt_headers: bool,
        #[arg(long)]
        recovery: bool,
        #[arg(short = 'z', long)]
        comment: Option<String>,
        #[arg(short = 't', long)]
        threads: Option<usize>,
        #[arg(long)]
        exclude: Vec<String>,
    },
    /// Extract archive with full directory paths
    #[command(visible_alias = "extract")]
    X {
        archive: PathBuf,
        dest: Option<PathBuf>,
        #[arg(short = 'p', long)]
        password: Option<String>,
        #[arg(short = 'o', long, value_enum, default_value_t = OverwriteArg::Overwrite)]
        overwrite: OverwriteArg,
        #[arg(long)]
        keep_broken: bool,
        #[arg(long)]
        only: Vec<String>,
    },
    /// Extract archive entries flat into destination (without paths)
    E {
        archive: PathBuf,
        dest: Option<PathBuf>,
        #[arg(short = 'p', long)]
        password: Option<String>,
        #[arg(short = 'o', long, value_enum, default_value_t = OverwriteArg::Overwrite)]
        overwrite: OverwriteArg,
    },
    /// List archive entries and metadata
    #[command(visible_alias = "list")]
    L {
        archive: PathBuf,
        #[arg(short = 'p', long)]
        password: Option<String>,
    },
    /// Test archive integrity (CRC32 / BLAKE3 / stream decode)
    #[command(visible_alias = "test")]
    T {
        archive: PathBuf,
        #[arg(short = 'p', long)]
        password: Option<String>,
    },
    /// Search inside archive entries without extracting to disk
    #[command(visible_alias = "find")]
    I {
        archive: PathBuf,
        query: String,
        #[arg(short = 'c', long)]
        case_sensitive: bool,
        #[arg(short = 'x', long)]
        hex: bool,
        #[arg(short = 'p', long)]
        password: Option<String>,
        #[arg(long, default_value_t = 200)]
        max_matches: usize,
    },
    /// Convert an archive to another supported format
    #[command(visible_alias = "convert")]
    Conv {
        source: PathBuf,
        dest: PathBuf,
        #[arg(short = 'l', long, value_enum, default_value_t = LevelArg::Normal)]
        level: LevelArg,
        #[arg(short = 'p', long)]
        src_password: Option<String>,
        #[arg(long)]
        dest_password: Option<String>,
    },
    /// Show detailed archive metadata & security properties
    Info {
        archive: PathBuf,
        #[arg(short = 'p', long)]
        password: Option<String>,
    },
    /// Run pure-Rust compression/decompression CPU & memory benchmark
    Bench {
        #[arg(short = 't', long)]
        threads: Option<usize>,
    },
    /// List all supported pure-Rust archive and compression formats
    Formats,
    /// Show About, Developer, License, User Agreement & Zero-Telemetry Privacy notice
    About,
    /// Install Windows Explorer Context Menu, file associations & PATH
    Install {
        /// Install system-wide (All Users, requires Administrator) instead of Current User
        #[arg(long)]
        system: bool,
    },
    /// Remove CrabPack Windows Explorer context menus & file associations
    Uninstall {
        #[arg(long)]
        system: bool,
    },
}

fn make_progress(quiet: bool) -> Option<ProgressCallback> {
    if quiet {
        return None;
    }
    Some(Arc::new(|u| {
        let pct = if u.bytes_total > 0 {
            (u.bytes_done as f64 / u.bytes_total as f64 * 100.0).min(100.0)
        } else {
            0.0
        };
        let speed_mb = u.speed_bps / (1024.0 * 1024.0);
        let el_s = u.elapsed_secs as u64;
        let eta_str = match u.eta_secs {
            Some(e) => format!("{:02}:{:02}", (e as u64) / 60, (e as u64) % 60),
            None => "--:--".to_string(),
        };
        let item: String = u.current_item.chars().take(28).collect();
        eprint!(
            "\r[{:<14}] {:5.1}% | {:6.2} MiB/s | {:02}:{:02} / ETA {} | {:<28}",
            u.stage,
            pct,
            speed_mb,
            el_s / 60,
            el_s % 60,
            eta_str,
            item
        );
        let _ = io::stderr().flush();
    }))
}

fn resolve_dest(dest: Option<PathBuf>, archive: &Path) -> PathBuf {
    dest.unwrap_or_else(|| {
        let stem = archive
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("extracted");
        archive.parent().unwrap_or_else(|| Path::new(".")).join(stem)
    })
}

fn main() {
    let cli = Cli::parse();
    let cancel = CancelToken::new();
    let c_clone = cancel.clone();
    let _ = ctrlc::set_handler(move || {
        c_clone.cancel();
    });

    let progress = make_progress(cli.json);

    let res = match cli.command {
        Commands::A {
            archive,
            inputs,
            level,
            codec,
            solid,
            no_solid,
            password,
            encrypt_headers,
            recovery,
            comment,
            threads,
            exclude,
        } => {
            let fmt = ArchiveFormat::from_path(&archive);
            let fmt = if fmt == ArchiveFormat::Unknown {
                ArchiveFormat::SevenZ
            } else {
                fmt
            };
            let opts = CreateOptions {
                format: fmt,
                level: level.into(),
                cpk_codec: codec.into(),
                solid: solid && !no_solid,
                smart_order: true,
                password,
                encrypt_headers,
                recovery_parity: recovery,
                comment,
                threads,
                eco_mode: cli.eco,
                exclude_patterns: exclude,
            };
            create_archive(&inputs, &archive, &opts, progress.as_ref(), Some(&cancel)).map(|()| {
                if !cli.json {
                    eprintln!();
                    println!("Created {}", archive.display());
                }
            })
        }
        Commands::X {
            archive,
            dest,
            password,
            overwrite,
            keep_broken,
            only,
        } => {
            let dest_dir = resolve_dest(dest, &archive);
            let opts = ExtractOptions {
                password,
                overwrite: overwrite.into(),
                full_paths: true,
                keep_broken,
                selected_entries: if only.is_empty() { None } else { Some(only) },
                max_total_bytes: None,
                eco_mode: cli.eco,
            };
            extract_archive(&archive, &dest_dir, &opts, progress.as_ref(), Some(&cancel)).map(
                |count| {
                    if !cli.json {
                        eprintln!();
                        println!("Extracted {count} file(s) to {}", dest_dir.display());
                    }
                },
            )
        }
        Commands::E {
            archive,
            dest,
            password,
            overwrite,
        } => {
            let dest_dir = resolve_dest(dest, &archive);
            let opts = ExtractOptions {
                password,
                overwrite: overwrite.into(),
                full_paths: false,
                keep_broken: false,
                selected_entries: None,
                max_total_bytes: None,
                eco_mode: cli.eco,
            };
            extract_archive(&archive, &dest_dir, &opts, progress.as_ref(), Some(&cancel)).map(
                |count| {
                    if !cli.json {
                        eprintln!();
                        println!("Extracted {count} file(s) flat to {}", dest_dir.display());
                    }
                },
            )
        }
        Commands::L { archive, password } => inspect_and_list(&archive, password.as_deref()).map(
            |(info, entries)| {
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "info": info,
                            "entries": entries
                        }))
                        .unwrap()
                    );
                } else {
                    println!(
                        "Archive: {} ({}) | Files: {} | Dirs: {} | Unpacked: {} | Ratio: {:.1}%",
                        archive.display(),
                        info.format.display_name(),
                        info.file_count,
                        info.dir_count,
                        format_bytes(info.unpacked_total),
                        info.compression_ratio()
                    );
                    println!("{:-<84}", "");
                    println!(
                        "{:>12}  {:>12}  {:<12}  {}",
                        "Size", "Packed", "Method", "Name"
                    );
                    println!("{:-<84}", "");
                    for e in entries {
                        let packed = e
                            .packed_size
                            .map(format_bytes)
                            .unwrap_or_else(|| "-".to_string());
                        let enc = if e.encrypted { "*" } else { " " };
                        println!(
                            "{:>12}  {:>12}  {:<12} {}{}",
                            if e.is_dir { "<DIR>".to_string() } else { format_bytes(e.size) },
                            packed,
                            e.method,
                            enc,
                            e.path
                        );
                    }
                }
            },
        ),
        Commands::T { archive, password } => {
            test_archive(&archive, password.as_deref(), progress.as_ref(), Some(&cancel)).map(
                |rep| {
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&rep).unwrap());
                    } else {
                        eprintln!();
                        println!(
                            "Verified {}/{} entries in {} ms",
                            rep.verified_entries, rep.total_entries, rep.elapsed_ms
                        );
                        for (name, err) in &rep.failed_entries {
                            eprintln!("  FAIL {name}: {err}");
                        }
                    }
                },
            )
        }
        Commands::I {
            archive,
            query,
            case_sensitive,
            hex,
            password,
            max_matches,
        } => search_archive(
            &archive,
            &SearchOptions {
                query,
                case_sensitive,
                hex_mode: hex,
                password,
                max_matches,
            },
            Some(&cancel),
        )
        .map(|matches| {
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&matches).unwrap());
            } else {
                println!("Found {} match(es):", matches.len());
                for m in matches {
                    println!("  {} @ 0x{:x}: {}", m.entry_path, m.offset, m.preview);
                }
            }
        }),
        Commands::Conv {
            source,
            dest,
            level,
            src_password,
            dest_password,
        } => {
            let fmt = ArchiveFormat::from_path(&dest);
            let opts = CreateOptions {
                format: if fmt == ArchiveFormat::Unknown {
                    ArchiveFormat::SevenZ
                } else {
                    fmt
                },
                level: level.into(),
                password: dest_password,
                eco_mode: cli.eco,
                ..Default::default()
            };
            convert_archive(
                &source,
                &dest,
                src_password.as_deref(),
                &opts,
                progress.as_ref(),
                Some(&cancel),
            )
            .map(|()| {
                if !cli.json {
                    eprintln!();
                    println!("Converted {} -> {}", source.display(), dest.display());
                }
            })
        }
        Commands::Info { archive, password } => {
            inspect_and_list(&archive, password.as_deref()).map(|(info, _)| {
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&info).unwrap());
                } else {
                    println!("Format:       {}", info.format.display_name());
                    println!("File size:    {}", format_bytes(info.file_size));
                    println!("Unpacked:     {}", format_bytes(info.unpacked_total));
                    println!("Packed:       {}", format_bytes(info.packed_total));
                    println!("Ratio:        {:.1}%", info.compression_ratio());
                    println!("Files / Dirs: {} / {}", info.file_count, info.dir_count);
                    println!("Solid:        {}", info.is_solid);
                    println!("Encrypted:    {}", info.is_encrypted);
                    println!("Recovery:     {}", info.has_recovery);
                    println!("Multivolume:  {}", info.is_multivolume);
                    if let Some(off) = info.sfx_offset {
                        println!("SFX offset:   0x{off:x}");
                    }
                    if let Some(c) = &info.comment {
                        println!("Comment:      {c}");
                    }
                    for n in &info.notes {
                        println!("Note:         {n}");
                    }
                }
            })
        }
        Commands::Bench { threads } => run_benchmark(cli.eco, threads).map(|rep| {
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap());
            } else {
                println!(
                    "Crabpack Benchmark (Threads: {} | System RAM: {} MiB | Eco: {})",
                    rep.threads_used, rep.total_ram_mb, rep.eco_mode
                );
                println!("  Single-thread Compress:   {:.1} MiB/s", rep.single_compress_mbps);
                println!("  Single-thread Decompress: {:.1} MiB/s", rep.single_decompress_mbps);
                println!("  Multi-thread Compress:    {:.1} MiB/s", rep.multi_compress_mbps);
                println!("  Multi-thread Decompress:  {:.1} MiB/s", rep.multi_decompress_mbps);
                println!("  Compression Ratio:        {:.1}%", rep.ratio_percent);
            }
        }),
        Commands::Formats => {
            let rows = [
                ("7z / CB7 / 7z SFX", "Create, Extract, Test, Search (LZMA/LZMA2/BCJ/AES-256)"),
                ("ZIP / ZIPX / JAR / APK / DOCX / SFX", "Create, Extract, Test, Search (Deflate/LZMA/XZ/AES)"),
                ("CPK / CPK SFX", "Create, Extract, Test, Search (Solid LZ4/Deflate/LZMA2 + BLAKE3/Parity)"),
                ("RAR5 / CBR / RAR5 SFX", "List, Extract, Test, Search (m0-m5, Solid, Delta/E8/E8E9/ARM)"),
                ("RAR4", "List, Test & Store (0x30) Extract"),
                ("CAB", "Create (MSZIP/Store), Extract, Test, Search"),
                ("ISO / IMG (ISO-9660 + Joliet)", "List, Extract, Test, Search"),
                ("LHA / LZH", "List, Extract, Test, Search"),
                ("AR / A / DEB", "List, Extract, Test, Search"),
                ("TAR / TAR.GZ / TAR.XZ / TAR.LZ4", "Create, Extract, Test, Search"),
                ("TAR.BZ2 / TAR.ZST / TAR.LZMA", "List, Extract, Test, Search"),
                ("GZ / BZ2 / XZ / ZST / LZ4 / LZMA", "Single-stream Decompress, Test, Search"),
            ];
            if cli.json {
                let json_rows: Vec<_> = rows
                    .iter()
                    .map(|(fmt, cap)| serde_json::json!({ "format": fmt, "capabilities": cap }))
                    .collect();
                println!("{}", serde_json::to_string_pretty(&json_rows).unwrap());
            } else {
                println!("Crabpack Pure-Rust Supported Formats:");
                for (fmt, cap) in rows {
                    println!("  {:<36} {}", fmt, cap);
                }
            }
            Ok(())
        }
        Commands::About => {
            use crabpack_core::legal::{
                APP_NAME, DEVELOPER_NAME, LICENSE_AGREEMENT, USER_AGREEMENT, YOUTUBE_URL,
                ZERO_TELEMETRY_SUMMARY,
            };
            println!("{APP_NAME} v{}", crabpack_core::version());
            println!("Developed by: {DEVELOPER_NAME}");
            println!("YouTube:      {YOUTUBE_URL}");
            println!("\n{ZERO_TELEMETRY_SUMMARY}\n\n{USER_AGREEMENT}\n\n{LICENSE_AGREEMENT}");
            Ok(())
        }
        Commands::Install { system } => (|| -> crabpack_core::CrabResult<()> {
            use crabpack_core::windows_shell::{
                InstallScope, ShellInstallConfig, default_install_dir, install_windows_integration,
            };
            let scope = if system {
                InstallScope::SystemWide
            } else {
                InstallScope::CurrentUser
            };
            let mut cfg = ShellInstallConfig::default();
            cfg.scope = scope;
            cfg.install_dir = default_install_dir(scope);
            let cur = std::env::current_exe()?;
            let dir = cur.parent().ok_or_else(|| {
                crabpack_core::CrabError::Format("cannot resolve exe folder".into())
            })?;
            let ui_src = dir.join("crabpack-ui.exe");
            let ico_bytes = include_bytes!("../../crabpack-ui/assets/crabpack.ico");
            let rep = install_windows_integration(
                &cfg,
                if ui_src.is_file() { Ok(&ui_src) } else { Ok(&cur) },
                Some(Ok(&cur)),
                ico_bytes,
            )?;
            println!(
                "Installed CrabPack to {} (context menu: {}, {} file associations)",
                rep.install_dir.display(),
                rep.context_menu_registered,
                rep.associations_registered
            );
            Ok(())
        })(),
        Commands::Uninstall { system } => {
            use crabpack_core::windows_shell::{InstallScope, uninstall_windows_integration};
            let scope = if system {
                InstallScope::SystemWide
            } else {
                InstallScope::CurrentUser
            };
            uninstall_windows_integration(scope).map(|()| {
                println!("Removed CrabPack Windows shell integration ({scope:?}).");
            })
        }
    };

    if let Err(e) = res {
        eprintln!("\nError: {e}");
        std::process::exit(1);
    }
}
