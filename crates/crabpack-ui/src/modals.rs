use crate::theme::{ThemeKind, palette};
use crabpack_core::legal::{
    DEVELOPER_NAME, LICENSE_AGREEMENT, USER_AGREEMENT, YOUTUBE_URL, ZERO_TELEMETRY_SUMMARY,
};
use crabpack_core::windows_shell::{InstallScope, ShellInstallConfig, default_install_dir, is_process_elevated};
use crabpack_core::{
    ArchiveFormat, ArchiveInfo, BenchmarkReport, CodecKind, CompressionLevel, OverwritePolicy,
    SearchMatch, TestReport, format_bytes,
};
use egui::{Color32, RichText, Ui};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Default)]
pub struct PreviewModalState {
    pub open: bool,
    pub entry_path: String,
    pub total_size: u64,
    pub is_binary: bool,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedSettings {
    pub theme: ThemeKind,
    pub eco_mode: bool,
    pub default_format: ArchiveFormat,
    pub default_level: CompressionLevel,
    pub max_threads: usize,
    #[serde(default)]
    pub accepted_agreement: bool,
}

#[derive(Debug, Clone)]
pub struct InstallModalState {
    pub open: bool,
    pub scope: InstallScope,
    pub install_dir: String,
    pub context_menu: bool,
    pub file_associations: bool,
    pub add_to_path: bool,
    pub start_menu_shortcut: bool,
    pub desktop_shortcut: bool,
    pub agreed_terms: bool,
    pub status: Option<(bool, String)>,
}

impl Default for InstallModalState {
    fn default() -> Self {
        let def = ShellInstallConfig::default();
        Self {
            open: false,
            scope: def.scope,
            install_dir: def.install_dir.display().to_string(),
            context_menu: def.context_menu,
            file_associations: def.file_associations,
            add_to_path: def.add_to_path,
            start_menu_shortcut: def.start_menu_shortcut,
            desktop_shortcut: def.desktop_shortcut,
            agreed_terms: false,
            status: None,
        }
    }
}

pub enum InstallModalAction {
    None,
    RunInstall,
    RunUninstall,
}

pub enum AgreementAction {
    None,
    Accepted,
    Declined,
}

pub enum AboutAction {
    None,
    OpenAgreement,
    OpenInstall,
}

#[derive(Debug, Clone)]
pub struct CreateModalState {
    pub open: bool,
    pub inputs: Vec<PathBuf>,
    pub output_path: String,
    pub format: ArchiveFormat,
    pub level: CompressionLevel,
    pub cpk_codec: CodecKind,
    pub solid: bool,
    pub smart_order: bool,
    pub password: String,
    pub encrypt_headers: bool,
    pub recovery_parity: bool,
    pub comment: String,
    pub threads: usize,
    pub exclude_patterns: String,
}

impl Default for CreateModalState {
    fn default() -> Self {
        Self {
            open: false,
            inputs: Vec::new(),
            output_path: String::new(),
            format: ArchiveFormat::SevenZ,
            level: CompressionLevel::Normal,
            cpk_codec: CodecKind::Lzma2,
            solid: true,
            smart_order: true,
            password: String::new(),
            encrypt_headers: false,
            recovery_parity: false,
            comment: String::new(),
            threads: 2,
            exclude_patterns: String::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ExtractModalState {
    pub open: bool,
    pub archive_path: PathBuf,
    pub dest_dir: String,
    pub password: String,
    pub full_paths: bool,
    pub overwrite: OverwritePolicy,
    pub keep_broken: bool,
    pub selected_only: bool,
    pub open_after: bool,
}

impl Default for ExtractModalState {
    fn default() -> Self {
        Self {
            open: false,
            archive_path: PathBuf::new(),
            dest_dir: String::new(),
            password: String::new(),
            full_paths: true,
            overwrite: OverwritePolicy::Overwrite,
            keep_broken: false,
            selected_only: false,
            open_after: true,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct FindModalState {
    pub open: bool,
    pub query: String,
    pub case_sensitive: bool,
    pub hex_mode: bool,
    pub password: String,
    pub results: Vec<SearchMatch>,
    pub searched: bool,
}

#[derive(Debug, Clone)]
pub struct ConvertModalState {
    pub open: bool,
    pub source_archive: PathBuf,
    pub dest_path: String,
    pub format: ArchiveFormat,
    pub level: CompressionLevel,
    pub src_password: String,
    pub dest_password: String,
}

impl Default for ConvertModalState {
    fn default() -> Self {
        Self {
            open: false,
            source_archive: PathBuf::new(),
            dest_path: String::new(),
            format: ArchiveFormat::SevenZ,
            level: CompressionLevel::Normal,
            src_password: String::new(),
            dest_password: String::new(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct PasswordModalState {
    pub open: bool,
    pub archive_path: PathBuf,
    pub password: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SettingsModalState {
    pub open: bool,
    pub theme: ThemeKind,
    pub eco_mode: bool,
    pub default_format: ArchiveFormat,
    pub default_level: CompressionLevel,
    pub max_threads: usize,
}

pub enum ModalAction {
    None,
    StartCreate,
    StartExtract,
    StartSearch,
    StartConvert,
    RunBenchmark,
    RetryOpenWithPassword,
}

pub fn render_create_modal(
    ctx: &egui::Context,
    st: &mut CreateModalState,
    max_cpus: usize,
) -> ModalAction {
    let mut action = ModalAction::None;
    let mut open = st.open;
    let mut close_clicked = false;
    egui::Window::new("Create Archive")
        .open(&mut open)
        .resizable(false)
        .default_width(500.0)
        .show(ctx, |ui| {
            ui.label(format!("Selected {} input item(s)", st.inputs.len()));
            ui.add_space(4.0);

            egui::Grid::new("create_grid").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                ui.label("Output file:");
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut st.output_path).desired_width(270.0));
                    if ui.button("Browse...").clicked()
                        && let Some(p) = rfd::FileDialog::new().save_file()
                    {
                        st.output_path = p.display().to_string();
                    }
                });
                ui.end_row();

                ui.label("Format:");
                ui.horizontal_wrapped(|ui| {
                    for (fmt, lbl) in [
                        (ArchiveFormat::SevenZ, "7z"),
                        (ArchiveFormat::Zip, "ZIP"),
                        (ArchiveFormat::Cpk, "CPK Solid"),
                        (ArchiveFormat::Cab, "CAB"),
                        (ArchiveFormat::TarGz, "TAR.GZ"),
                        (ArchiveFormat::TarXz, "TAR.XZ"),
                        (ArchiveFormat::TarLz4, "TAR.LZ4"),
                    ] {
                        if ui.selectable_label(st.format == fmt, lbl).clicked() {
                            st.format = fmt;
                            let base = strip_archive_ext(&st.output_path);
                            st.output_path = format!("{base}.{}", fmt.default_extension());
                        }
                    }
                });
                ui.end_row();

                if st.format == ArchiveFormat::Cpk {
                    ui.label("CPK Codec:");
                    ui.horizontal(|ui| {
                        for (c, lbl) in [
                            (CodecKind::Lz4, "LZ4 (Ultra Fast)"),
                            (CodecKind::Deflate, "Deflate (SIMD)"),
                            (CodecKind::Lzma2, "LZMA2 (Max Ratio)"),
                            (CodecKind::Store, "Store"),
                        ] {
                            if ui.selectable_label(st.cpk_codec == c, lbl).clicked() {
                                st.cpk_codec = c;
                            }
                        }
                    });
                    ui.end_row();
                }

                ui.label("Compression:");
                egui::ComboBox::from_id_salt("create_level")
                    .selected_text(st.level.label())
                    .show_ui(ui, |ui| {
                        for lvl in [
                            CompressionLevel::Store,
                            CompressionLevel::Fastest,
                            CompressionLevel::Fast,
                            CompressionLevel::Normal,
                            CompressionLevel::Maximum,
                            CompressionLevel::Ultra,
                        ] {
                            ui.selectable_value(&mut st.level, lvl, lvl.label());
                        }
                    });
                ui.end_row();

                ui.label("Threads:");
                ui.add(egui::Slider::new(&mut st.threads, 1..=max_cpus.max(1)));
                ui.end_row();

                ui.label("Password (AES-256):");
                ui.add(egui::TextEdit::singleline(&mut st.password).password(true).desired_width(240.0));
                ui.end_row();

                ui.label("Exclude globs:");
                ui.add(
                    egui::TextEdit::singleline(&mut st.exclude_patterns)
                        .hint_text("e.g. *.tmp, target/*")
                        .desired_width(240.0),
                );
                ui.end_row();

                if matches!(st.format, ArchiveFormat::Zip | ArchiveFormat::Cpk) {
                    ui.label("Comment:");
                    ui.add(egui::TextEdit::singleline(&mut st.comment).desired_width(240.0));
                    ui.end_row();
                }
            });

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if matches!(st.format, ArchiveFormat::SevenZ | ArchiveFormat::Cpk) {
                    ui.checkbox(&mut st.solid, "Solid archive");
                    ui.checkbox(&mut st.smart_order, "Smart file order");
                    if !st.password.is_empty() {
                        ui.checkbox(&mut st.encrypt_headers, "Encrypt headers");
                    }
                }
                if st.format == ArchiveFormat::Cpk {
                    ui.checkbox(&mut st.recovery_parity, "Recovery parity");
                }
            });

            ui.separator();
            ui.horizontal(|ui| {
                if ui.button("Compress Now").clicked() {
                    action = ModalAction::StartCreate;
                }
                if ui.button("Cancel").clicked() {
                    close_clicked = true;
                }
            });
        });
    st.open = open && !close_clicked;
    action
}

pub fn render_extract_modal(ctx: &egui::Context, st: &mut ExtractModalState) -> ModalAction {
    let mut action = ModalAction::None;
    let mut open = st.open;
    let mut close_clicked = false;
    egui::Window::new("Extract Archive")
        .open(&mut open)
        .resizable(false)
        .default_width(470.0)
        .show(ctx, |ui| {
            ui.label(format!("Archive: {}", st.archive_path.display()));
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label("Destination:");
                ui.add(egui::TextEdit::singleline(&mut st.dest_dir).desired_width(270.0));
                if ui.button("Browse...").clicked()
                    && let Some(dir) = rfd::FileDialog::new().pick_folder()
                {
                    st.dest_dir = dir.display().to_string();
                }
            });

            ui.horizontal(|ui| {
                ui.label("Password:");
                ui.add(egui::TextEdit::singleline(&mut st.password).password(true).desired_width(220.0));
            });

            ui.horizontal(|ui| {
                ui.label("Overwrite:");
                ui.radio_value(&mut st.overwrite, OverwritePolicy::Overwrite, "Overwrite");
                ui.radio_value(&mut st.overwrite, OverwritePolicy::Skip, "Skip");
                ui.radio_value(&mut st.overwrite, OverwritePolicy::Rename, "Auto-Rename");
            });

            ui.horizontal(|ui| {
                ui.checkbox(&mut st.full_paths, "Full paths");
                ui.checkbox(&mut st.selected_only, "Selected only");
                ui.checkbox(&mut st.keep_broken, "Keep broken files");
                ui.checkbox(&mut st.open_after, "Open folder");
            });

            ui.separator();
            ui.horizontal(|ui| {
                if ui.button("Extract").clicked() {
                    action = ModalAction::StartExtract;
                }
                if ui.button("Cancel").clicked() {
                    close_clicked = true;
                }
            });
        });
    st.open = open && !close_clicked;
    action
}

pub fn render_find_modal(
    ctx: &egui::Context,
    st: &mut FindModalState,
    theme: ThemeKind,
) -> ModalAction {
    let mut action = ModalAction::None;
    let mut open = st.open;
    let pal = palette(theme);
    egui::Window::new("Find Inside Archive")
        .open(&mut open)
        .default_width(560.0)
        .default_height(360.0)
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label("Query:");
                let resp = ui.add(egui::TextEdit::singleline(&mut st.query).desired_width(240.0));
                if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    action = ModalAction::StartSearch;
                }
                if ui.button("Search").clicked() {
                    action = ModalAction::StartSearch;
                }
            });
            ui.horizontal(|ui| {
                ui.checkbox(&mut st.case_sensitive, "Case sensitive");
                ui.checkbox(&mut st.hex_mode, "Hex bytes");
                ui.label("Password:");
                ui.add(egui::TextEdit::singleline(&mut st.password).password(true).desired_width(140.0));
            });
            ui.separator();
            if st.searched {
                ui.label(
                    RichText::new(format!("{} match(es)", st.results.len())).color(pal.text_muted),
                );
            }
            egui::ScrollArea::vertical().max_height(220.0).show(ui, |ui| {
                for m in &st.results {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&m.entry_path).strong());
                        ui.label(RichText::new(format!("@ 0x{:x}", m.offset)).color(pal.accent));
                    });
                    ui.label(RichText::new(&m.preview).monospace().color(pal.text_muted));
                    ui.separator();
                }
            });
        });
    st.open = open;
    action
}

pub fn render_convert_modal(ctx: &egui::Context, st: &mut ConvertModalState) -> ModalAction {
    let mut action = ModalAction::None;
    let mut open = st.open;
    let mut close_clicked = false;
    egui::Window::new("Convert Archive")
        .open(&mut open)
        .resizable(false)
        .default_width(460.0)
        .show(ctx, |ui| {
            ui.label(format!("Source: {}", st.source_archive.display()));
            ui.horizontal(|ui| {
                ui.label("Output:");
                ui.add(egui::TextEdit::singleline(&mut st.dest_path).desired_width(270.0));
                if ui.button("Browse...").clicked()
                    && let Some(p) = rfd::FileDialog::new().save_file()
                {
                    st.dest_path = p.display().to_string();
                }
            });
            ui.horizontal_wrapped(|ui| {
                ui.label("Target format:");
                for (fmt, lbl) in [
                    (ArchiveFormat::SevenZ, "7z"),
                    (ArchiveFormat::Zip, "ZIP"),
                    (ArchiveFormat::Cpk, "CPK"),
                    (ArchiveFormat::Cab, "CAB"),
                    (ArchiveFormat::TarGz, "TAR.GZ"),
                    (ArchiveFormat::TarXz, "TAR.XZ"),
                    (ArchiveFormat::TarLz4, "TAR.LZ4"),
                ] {
                    if ui.selectable_label(st.format == fmt, lbl).clicked() {
                        st.format = fmt;
                        let base = strip_archive_ext(&st.dest_path);
                        st.dest_path = format!("{base}.{}", fmt.default_extension());
                    }
                }
            });
            ui.horizontal(|ui| {
                ui.label("Level:");
                egui::ComboBox::from_id_salt("conv_level")
                    .selected_text(st.level.label())
                    .show_ui(ui, |ui| {
                        for lvl in [
                            CompressionLevel::Store,
                            CompressionLevel::Fastest,
                            CompressionLevel::Fast,
                            CompressionLevel::Normal,
                            CompressionLevel::Maximum,
                            CompressionLevel::Ultra,
                        ] {
                            ui.selectable_value(&mut st.level, lvl, lvl.label());
                        }
                    });
            });
            ui.separator();
            ui.horizontal(|ui| {
                if ui.button("Convert").clicked() {
                    action = ModalAction::StartConvert;
                }
                if ui.button("Cancel").clicked() {
                    close_clicked = true;
                }
            });
        });
    st.open = open && !close_clicked;
    action
}

pub fn render_info_modal(
    ctx: &egui::Context,
    open: &mut bool,
    info: Option<&ArchiveInfo>,
    theme: ThemeKind,
) {
    let pal = palette(theme);
    egui::Window::new("Archive Properties & Security")
        .open(open)
        .resizable(false)
        .default_width(450.0)
        .show(ctx, |ui| {
            let Some(info) = info else {
                ui.label("Open an archive to inspect its properties.");
                return;
            };
            egui::Grid::new("info_grid").num_columns(2).spacing([16.0, 6.0]).show(ui, |ui| {
                ui.label("Format:");
                ui.label(RichText::new(info.format.display_name()).strong());
                ui.end_row();
                ui.label("File Size:");
                ui.label(format_bytes(info.file_size));
                ui.end_row();
                ui.label("Unpacked / Packed:");
                ui.label(format!(
                    "{} / {} ({:.1}%)",
                    format_bytes(info.unpacked_total),
                    format_bytes(info.packed_total),
                    info.compression_ratio()
                ));
                ui.end_row();
                ui.label("Entries:");
                ui.label(format!("{} files, {} folders", info.file_count, info.dir_count));
                ui.end_row();
                ui.label("Flags:");
                ui.horizontal(|ui| {
                    badge(ui, "Solid", info.is_solid, pal.accent);
                    badge(ui, "Encrypted", info.is_encrypted, pal.warning);
                    badge(ui, "Recovery", info.has_recovery, pal.success);
                    badge(ui, "Volumes", info.is_multivolume, pal.accent);
                });
                ui.end_row();
                if let Some(off) = info.sfx_offset {
                    ui.label("SFX Payload Offset:");
                    ui.label(RichText::new(format!("0x{off:X} ({off} bytes)")).monospace());
                    ui.end_row();
                }
            });
            if let Some(c) = &info.comment {
                ui.add_space(6.0);
                ui.label(RichText::new("Comment:").strong());
                ui.label(c);
            }
            if !info.notes.is_empty() {
                ui.add_space(6.0);
                ui.label(RichText::new("Engine Notes:").strong());
                for n in &info.notes {
                    ui.label(RichText::new(format!("• {n}")).color(pal.text_muted));
                }
            }
        });
}

fn badge(ui: &mut Ui, text: &str, active: bool, color: Color32) {
    let fg = if active { color } else { Color32::GRAY };
    ui.label(RichText::new(format!("[{text}: {}]", if active { "Yes" } else { "No" })).color(fg).small());
}

pub fn render_benchmark_modal(
    ctx: &egui::Context,
    open: &mut bool,
    report: Option<&BenchmarkReport>,
    running: bool,
    theme: ThemeKind,
) -> ModalAction {
    let mut action = ModalAction::None;
    let pal = palette(theme);
    egui::Window::new("Hardware & Codec Benchmark")
        .open(open)
        .resizable(false)
        .default_width(430.0)
        .show(ctx, |ui| {
            ui.label("Measures pure-Rust SIMD compression & decompression throughput.");
            ui.add_space(6.0);
            if running {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Running benchmark...");
                });
            } else if ui.button("Run Benchmark").clicked() {
                action = ModalAction::RunBenchmark;
            }
            if let Some(r) = report {
                ui.separator();
                egui::Grid::new("bench_grid").num_columns(2).spacing([16.0, 6.0]).show(ui, |ui| {
                    ui.label("Threads / RAM:");
                    ui.label(format!(
                        "{} thread(s) | {} MiB RAM ({})",
                        r.threads_used,
                        r.total_ram_mb,
                        if r.eco_mode { "Eco" } else { "Normal" }
                    ));
                    ui.end_row();
                    ui.label("Single-Thread Compress:");
                    ui.label(RichText::new(format!("{:.1} MiB/s", r.single_compress_mbps)).color(pal.accent));
                    ui.end_row();
                    ui.label("Single-Thread Decompress:");
                    ui.label(RichText::new(format!("{:.1} MiB/s", r.single_decompress_mbps)).color(pal.success));
                    ui.end_row();
                    ui.label("Multi-Thread Compress:");
                    ui.label(RichText::new(format!("{:.1} MiB/s", r.multi_compress_mbps)).strong().color(pal.accent));
                    ui.end_row();
                    ui.label("Multi-Thread Decompress:");
                    ui.label(RichText::new(format!("{:.1} MiB/s", r.multi_decompress_mbps)).strong().color(pal.success));
                    ui.end_row();
                    ui.label("Ratio:");
                    ui.label(format!("{:.1}%", r.ratio_percent));
                    ui.end_row();
                });
            }
        });
    action
}

pub fn render_test_report_modal(
    ctx: &egui::Context,
    open: &mut bool,
    report: Option<&TestReport>,
    theme: ThemeKind,
) {
    let pal = palette(theme);
    egui::Window::new("Integrity Test Results")
        .open(open)
        .default_width(440.0)
        .show(ctx, |ui| {
            let Some(r) = report else { return };
            let ok = r.failed_entries.is_empty();
            let msg = if ok {
                format!(
                    "All {}/{} entries verified in {} ms (no errors).",
                    r.verified_entries, r.total_entries, r.elapsed_ms
                )
            } else {
                format!(
                    "{}/{} verified; {} error(s) found.",
                    r.verified_entries,
                    r.total_entries,
                    r.failed_entries.len()
                )
            };
            ui.label(RichText::new(msg).color(if ok { pal.success } else { pal.danger }).strong());
            if !ok {
                ui.separator();
                egui::ScrollArea::vertical().max_height(180.0).show(ui, |ui| {
                    for (name, err) in &r.failed_entries {
                        ui.label(RichText::new(format!("{name}: {err}")).color(pal.danger));
                    }
                });
            }
        });
}

pub fn render_password_modal(ctx: &egui::Context, st: &mut PasswordModalState) -> ModalAction {
    let mut action = ModalAction::None;
    let mut open = st.open;
    let mut close_clicked = false;
    egui::Window::new("Encrypted Archive Password")
        .open(&mut open)
        .resizable(false)
        .default_width(360.0)
        .show(ctx, |ui| {
            ui.label(format!("Archive: {}", st.archive_path.display()));
            if let Some(err) = &st.error {
                ui.label(RichText::new(err).color(Color32::LIGHT_RED));
            }
            let resp = ui.add(
                egui::TextEdit::singleline(&mut st.password)
                    .password(true)
                    .hint_text("Enter password")
                    .desired_width(280.0),
            );
            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                action = ModalAction::RetryOpenWithPassword;
            }
            ui.horizontal(|ui| {
                if ui.button("Unlock").clicked() {
                    action = ModalAction::RetryOpenWithPassword;
                }
                if ui.button("Cancel").clicked() {
                    close_clicked = true;
                }
            });
        });
    st.open = open && !close_clicked;
    action
}

pub fn render_settings_modal(
    ctx: &egui::Context,
    st: &mut SettingsModalState,
    max_cpus: usize,
) -> bool {
    let mut changed = false;
    let mut open = st.open;
    egui::Window::new("Crabpack Settings")
        .open(&mut open)
        .resizable(false)
        .default_width(420.0)
        .show(ctx, |ui| {
            egui::Grid::new("settings_grid").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                ui.label("UI Theme:");
                ui.horizontal(|ui| {
                    for t in [ThemeKind::Midnight, ThemeKind::Light, ThemeKind::Obsidian] {
                        if ui.selectable_label(st.theme == t, t.label()).clicked() {
                            st.theme = t;
                            changed = true;
                        }
                    }
                });
                ui.end_row();

                ui.label("Low-Spec / Eco Mode:");
                if ui
                    .checkbox(
                        &mut st.eco_mode,
                        "Reduce RAM buffers, cap threads, disable UI animations",
                    )
                    .changed()
                {
                    changed = true;
                }
                ui.end_row();

                ui.label("Max Worker Threads:");
                if ui
                    .add(egui::Slider::new(&mut st.max_threads, 1..=max_cpus.max(1)))
                    .changed()
                {
                    changed = true;
                }
                ui.end_row();

                ui.label("Default Format:");
                ui.horizontal_wrapped(|ui| {
                    for (f, lbl) in [
                        (ArchiveFormat::SevenZ, "7z"),
                        (ArchiveFormat::Zip, "ZIP"),
                        (ArchiveFormat::Cpk, "CPK"),
                        (ArchiveFormat::Cab, "CAB"),
                        (ArchiveFormat::TarGz, "TAR.GZ"),
                        (ArchiveFormat::TarXz, "TAR.XZ"),
                        (ArchiveFormat::TarLz4, "TAR.LZ4"),
                    ] {
                        if ui.selectable_value(&mut st.default_format, f, lbl).changed() {
                            changed = true;
                        }
                    }
                });
                ui.end_row();

                ui.label("Default Level:");
                egui::ComboBox::from_id_salt("def_lvl")
                    .selected_text(st.default_level.label())
                    .show_ui(ui, |ui| {
                        for lvl in [
                            CompressionLevel::Store,
                            CompressionLevel::Fastest,
                            CompressionLevel::Fast,
                            CompressionLevel::Normal,
                            CompressionLevel::Maximum,
                            CompressionLevel::Ultra,
                        ] {
                            if ui.selectable_value(&mut st.default_level, lvl, lvl.label()).changed() {
                                changed = true;
                            }
                        }
                    });
                ui.end_row();
            });
        });
    st.open = open;
    changed
}

pub fn render_preview_modal(
    ctx: &egui::Context,
    st: &mut PreviewModalState,
    theme: ThemeKind,
) {
    let pal = palette(theme);
    let mut open = st.open;
    egui::Window::new(format!("Preview — {}", st.entry_path))
        .open(&mut open)
        .default_width(640.0)
        .default_height(460.0)
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!(
                        "Size: {} | View: {}",
                        format_bytes(st.total_size),
                        if st.is_binary { "Hex Dump (first 8 KiB)" } else { "UTF-8 Text (up to 128 KiB)" }
                    ))
                    .small()
                    .color(pal.text_muted),
                );
            });
            ui.separator();
            egui::ScrollArea::both().show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut st.text.as_str())
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY),
                );
            });
        });
    st.open = open;
}

pub fn render_about_modal(
    ctx: &egui::Context,
    open: &mut bool,
    logo: Option<&egui::TextureHandle>,
    version: &str,
    ram_mb: u64,
    cpus: usize,
    active_threads: usize,
    eco_mode: bool,
    theme: ThemeKind,
) -> AboutAction {
    let mut act = AboutAction::None;
    if !*open {
        return act;
    }
    let pal = palette(theme);
    let mut is_open = *open;
    let mut close_clicked = false;

    egui::Window::new("About CrabPack — BhumiDesk Expert")
        .open(&mut is_open)
        .resizable(false)
        .default_width(600.0)
        .show(ctx, |ui| {
            ui.horizontal_top(|ui| {
                if let Some(tex) = logo {
                    egui::Frame::new()
                        .fill(Color32::from_rgb(245, 246, 249))
                        .corner_radius(egui::CornerRadius::same(12))
                        .inner_margin(egui::Margin::same(6))
                        .stroke(egui::Stroke::new(1.0, pal.border))
                        .show(ui, |ui| {
                            ui.add(
                                egui::Image::new(tex)
                                    .fit_to_exact_size(egui::vec2(148.0, 148.0))
                                    .corner_radius(egui::CornerRadius::same(8)),
                            );
                        });
                }
                ui.add_space(12.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new("CrabPack").size(24.0).strong().color(pal.accent));
                    ui.label(
                        RichText::new(format!("Version {version}  •  Built in 100% Pure Rust"))
                            .color(pal.text_muted),
                    );
                    ui.add_space(6.0);
                    egui::Frame::new()
                        .fill(pal.accent_soft)
                        .corner_radius(egui::CornerRadius::same(6))
                        .inner_margin(egui::Margin::symmetric(10, 6))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(format!("Developed by {DEVELOPER_NAME}"))
                                    .strong()
                                    .color(pal.accent),
                            );
                            ui.label(
                                RichText::new("High-efficiency desktop engineering crafted for both modern workstations and low-spec PCs.")
                                    .small()
                                    .color(pal.text_primary),
                            );
                            ui.hyperlink_to(
                                RichText::new("YouTube: @ebhumi (BhumiDesk Expert)").small().strong(),
                                YOUTUBE_URL,
                            );
                        });
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("Zero Telemetry • Zero Data Collection • 100% Local Offline Archiver")
                            .strong()
                            .color(pal.success),
                    );
                });
            });

            ui.add_space(8.0);
            ui.separator();
            ui.add_space(6.0);

            egui::Grid::new("about_details_grid")
                .num_columns(2)
                .spacing([14.0, 6.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("Engine:").strong().color(pal.text_muted));
                    ui.label("Pure-Rust multi-codec engine (opt-level 3, fat LTO, zero *-sys crates)");
                    ui.end_row();

                    ui.label(RichText::new("Privacy:").strong().color(pal.text_muted));
                    ui.label("Zero telemetry, zero analytics, zero outbound connections, local-only settings");
                    ui.end_row();

                    ui.label(RichText::new("Formats:").strong().color(pal.text_muted));
                    ui.label("RAR5 (m0–m5 + solid + SFX), RAR4, 7z/SFX, ZIP/ZIPX/APK/SFX, CPK, CAB, ISO/IMG, LHA/LZH, AR/DEB, TAR, GZ, BZ2, XZ, ZST, LZ4, LZMA");
                    ui.end_row();

                    ui.label(RichText::new("Security:").strong().color(pal.text_muted));
                    ui.label("AES-256-GCM headers & payloads, BLAKE3 + XOR parity, Zip-Slip & symlink-escape guard");
                    ui.end_row();

                    ui.label(RichText::new("Low-Spec Tuning:").strong().color(pal.text_muted));
                    ui.label(format!(
                        "{} (System: {} MiB RAM, {} CPUs, using {} worker threads)",
                        if eco_mode { "Eco Mode ON" } else { "High-Throughput Mode" },
                        ram_mb,
                        cpus,
                        active_threads
                    ));
                    ui.end_row();

                    ui.label(RichText::new("YouTube:").strong().color(pal.text_muted));
                    ui.hyperlink_to(YOUTUBE_URL, YOUTUBE_URL);
                    ui.end_row();

                    ui.label(RichText::new("License:").strong().color(pal.text_muted));
                    ui.label("Dual-licensed under MIT OR Apache-2.0");
                    ui.end_row();
                });

            ui.add_space(10.0);
            ui.separator();
            ui.horizontal(|ui| {
                if ui.button("License & User Agreement").clicked() {
                    act = AboutAction::OpenAgreement;
                }
                if ui.button("System Install & Context Menu").clicked() {
                    act = AboutAction::OpenInstall;
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Close").clicked() {
                        close_clicked = true;
                    }
                });
            });
        });

    *open = is_open && !close_clicked;
    act
}

pub fn render_agreement_modal(
    ctx: &egui::Context,
    open: &mut bool,
    already_accepted: bool,
    theme: ThemeKind,
) -> AgreementAction {
    let mut act = AgreementAction::None;
    if !*open {
        return act;
    }
    let pal = palette(theme);
    let mut is_open = *open;
    let mut close_clicked = false;

    egui::Window::new("License, User Agreement & Zero-Telemetry Privacy")
        .open(&mut is_open)
        .resizable(false)
        .default_width(600.0)
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("CrabPack File Archiver — Developed by {DEVELOPER_NAME}"))
                        .strong()
                        .color(pal.accent),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.hyperlink_to("YouTube @ebhumi", YOUTUBE_URL);
                });
            });
            ui.label(
                RichText::new("Zero Telemetry • No Data Collection • 100% Local Execution")
                    .strong()
                    .color(pal.success),
            );
            ui.add_space(6.0);

            let combined = format!(
                "{ZERO_TELEMETRY_SUMMARY}\n\n========================================\n\n{USER_AGREEMENT}\n\n========================================\n\n{LICENSE_AGREEMENT}"
            );
            egui::ScrollArea::vertical()
                .max_height(300.0)
                .show(ui, |ui| {
                    ui.add(
                        egui::TextEdit::multiline(&mut combined.as_str())
                            .font(egui::TextStyle::Monospace)
                            .desired_width(f32::INFINITY),
                    );
                });

            ui.add_space(8.0);
            ui.separator();
            ui.horizontal(|ui| {
                if ui.button(RichText::new("I Accept License & User Agreement").strong()).clicked() {
                    act = AgreementAction::Accepted;
                    close_clicked = true;
                }
                if !already_accepted && ui.button("Decline & Exit").clicked() {
                    act = AgreementAction::Declined;
                } else if already_accepted && ui.button("Close").clicked() {
                    close_clicked = true;
                }
            });
        });

    *open = is_open && !close_clicked;
    act
}

pub fn render_install_modal(
    ctx: &egui::Context,
    st: &mut InstallModalState,
    logo: Option<&egui::TextureHandle>,
    theme: ThemeKind,
) -> InstallModalAction {
    let mut act = InstallModalAction::None;
    if !st.open {
        return act;
    }
    let pal = palette(theme);
    let mut open = st.open;
    let mut close_clicked = false;
    let elevated = is_process_elevated();

    egui::Window::new("Install CrabPack & Windows Context Menu")
        .open(&mut open)
        .resizable(false)
        .default_width(570.0)
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                if let Some(tex) = logo {
                    egui::Frame::new()
                        .fill(Color32::from_rgb(245, 246, 249))
                        .corner_radius(egui::CornerRadius::same(8))
                        .inner_margin(egui::Margin::same(4))
                        .show(ui, |ui| {
                            ui.add(
                                egui::Image::new(tex)
                                    .fit_to_exact_size(egui::vec2(56.0, 56.0))
                                    .corner_radius(egui::CornerRadius::same(6)),
                            );
                        });
                }
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new("One-Click WinRAR-Style Windows Integration")
                            .size(16.0)
                            .strong()
                            .color(pal.accent),
                    );
                    ui.label(
                        RichText::new(format!("Developed by {DEVELOPER_NAME}  •  Zero Telemetry / No Data Collection"))
                            .small()
                            .color(pal.success),
                    );
                    ui.hyperlink_to("YouTube: @ebhumi (BhumiDesk Expert)", YOUTUBE_URL);
                });
            });
            ui.separator();

            ui.label(RichText::new("Install Scope:").strong());
            ui.horizontal(|ui| {
                if ui
                    .radio(st.scope == InstallScope::CurrentUser, "Current User (Instant, no UAC prompt)")
                    .clicked()
                {
                    st.scope = InstallScope::CurrentUser;
                    st.install_dir = default_install_dir(InstallScope::CurrentUser).display().to_string();
                }
                let sys_lbl = if elevated {
                    "System-Wide — All Users (Admin)"
                } else {
                    "System-Wide — All Users (UAC prompt)"
                };
                if ui
                    .radio(st.scope == InstallScope::SystemWide, sys_lbl)
                    .clicked()
                {
                    st.scope = InstallScope::SystemWide;
                    st.install_dir = default_install_dir(InstallScope::SystemWide).display().to_string();
                }
            });

            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label("Install Folder:");
                ui.add(egui::TextEdit::singleline(&mut st.install_dir).desired_width(350.0));
                if ui.button("Browse...").clicked()
                    && let Some(dir) = rfd::FileDialog::new().pick_folder()
                {
                    st.install_dir = dir.join("CrabPack").display().to_string();
                }
            });

            ui.add_space(6.0);
            ui.checkbox(
                &mut st.context_menu,
                "Add Windows Explorer Right-Click Context Menu (Add to .7z/.zip, Extract Here, Extract to folder, Test)",
            );
            ui.checkbox(
                &mut st.file_associations,
                "Associate archive formats (.rar, .7z, .cpk, .cab, .tar, .gz, .xz, .zst, .lz4, .lha)",
            );
            ui.checkbox(&mut st.add_to_path, "Add crabpack.exe CLI to Windows PATH");
            ui.horizontal(|ui| {
                ui.checkbox(&mut st.start_menu_shortcut, "Create Start Menu shortcut");
                ui.checkbox(&mut st.desktop_shortcut, "Create Desktop shortcut");
            });

            ui.add_space(6.0);
            egui::Frame::new()
                .fill(pal.bg_row_alt)
                .corner_radius(egui::CornerRadius::same(6))
                .inner_margin(egui::Margin::same(8))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new("Privacy & Zero Telemetry Guarantee")
                            .strong()
                            .color(pal.success),
                    );
                    ui.label(
                        RichText::new("CrabPack runs 100% offline with zero telemetry, zero crash uploads, and zero data collection.")
                            .small(),
                    );
                    ui.checkbox(
                        &mut st.agreed_terms,
                        "I accept the CrabPack License Agreement (MIT OR Apache-2.0) & User Agreement",
                    );
                });

            if let Some((ok, msg)) = &st.status {
                ui.add_space(4.0);
                let col = if *ok { pal.success } else { pal.danger };
                ui.label(RichText::new(msg).color(col).strong());
            }

            ui.add_space(8.0);
            ui.separator();
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        st.agreed_terms,
                        egui::Button::new(RichText::new("One-Click Install").strong()),
                    )
                    .clicked()
                {
                    act = InstallModalAction::RunInstall;
                }
                if ui.button("Uninstall Shell").clicked() {
                    act = InstallModalAction::RunUninstall;
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Close").clicked() {
                        close_clicked = true;
                    }
                });
            });
        });

    st.open = open && !close_clicked;
    act
}

pub fn strip_archive_ext(path: &str) -> &str {
    let lower = path.to_ascii_lowercase();
    for suffix in [
        ".tar.gz",
        ".tar.bz2",
        ".tar.xz",
        ".tar.zst",
        ".tar.lz4",
        ".tar.lzma",
    ] {
        if lower.ends_with(suffix) {
            return &path[..path.len() - suffix.len()];
        }
    }
    match path.rfind('.') {
        Some(dot) => &path[..dot],
        None => path,
    }
}
