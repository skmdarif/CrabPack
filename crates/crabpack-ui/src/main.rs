#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod modals;
mod theme;

use chrono::{DateTime, Local, Utc};
use crabpack_core::windows_shell::{
    InstallScope, ShellInstallConfig, install_windows_integration, is_process_elevated,
    relaunch_elevated, uninstall_windows_integration,
};
use crabpack_core::{
    ArchiveEntry, ArchiveFormat, ArchiveInfo, BenchmarkReport, CancelToken, CompressionLevel,
    CreateOptions, ExtractOptions, ProgressCallback, ProgressUpdate, ResourceGovernor,
    SearchMatch, SearchOptions, TestReport, convert_archive, create_archive,
    default_output_for_inputs, extract_archive, format_bytes, inspect_and_list, run_benchmark,
    search_archive, test_archive,
};
use eframe::egui;
use egui::RichText;
use egui_extras::{Column, TableBuilder};
use modals::{
    AboutAction, AgreementAction, ConvertModalState, CreateModalState, ExtractModalState,
    FindModalState, InstallModalAction, InstallModalState, ModalAction, PasswordModalState,
    PersistedSettings, PreviewModalState, SettingsModalState, render_about_modal,
    render_agreement_modal, render_benchmark_modal, render_convert_modal, render_create_modal,
    render_extract_modal, render_find_modal, render_info_modal, render_install_modal,
    render_password_modal, render_preview_modal, render_settings_modal, render_test_report_modal,
    strip_archive_ext,
};

const LOGO_SPLASH_PNG: &[u8] = include_bytes!("../assets/logo_splash.png");
const LOGO_ICON_PNG: &[u8] = include_bytes!("../assets/logo_icon.png");
const LOGO_ICO_BYTES: &[u8] = include_bytes!("../assets/crabpack.ico");

#[derive(Debug, Clone)]
enum StartupAction {
    None,
    Open(PathBuf),
    Pack(Vec<PathBuf>),
    QuickPack(PathBuf, ArchiveFormat),
    ExtractHere(PathBuf),
    ExtractDir(PathBuf),
    ExtractDialog(PathBuf),
    Test(PathBuf),
    SetupDialog,
    Install(InstallScope),
    Uninstall,
}

fn parse_startup_action() -> StartupAction {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        return StartupAction::None;
    }
    match args[0].as_str() {
        "--setup" => StartupAction::SetupDialog,
        "--install-system" => StartupAction::Install(InstallScope::SystemWide),
        "--install-user" => StartupAction::Install(InstallScope::CurrentUser),
        "--uninstall" => StartupAction::Uninstall,
        "--pack" if args.len() > 1 => {
            StartupAction::Pack(args[1..].iter().map(PathBuf::from).collect())
        }
        "--quick-pack-7z" if args.len() > 1 => {
            StartupAction::QuickPack(PathBuf::from(&args[1]), ArchiveFormat::SevenZ)
        }
        "--quick-pack-zip" if args.len() > 1 => {
            StartupAction::QuickPack(PathBuf::from(&args[1]), ArchiveFormat::Zip)
        }
        "--extract-here" if args.len() > 1 => {
            StartupAction::ExtractHere(PathBuf::from(&args[1]))
        }
        "--extract-dir" if args.len() > 1 => {
            StartupAction::ExtractDir(PathBuf::from(&args[1]))
        }
        "--extract-dialog" if args.len() > 1 => {
            StartupAction::ExtractDialog(PathBuf::from(&args[1]))
        }
        "--test" if args.len() > 1 => StartupAction::Test(PathBuf::from(&args[1])),
        other => StartupAction::Open(PathBuf::from(other)),
    }
}
use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use theme::{ThemeKind, apply_theme, palette};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SortCol {
    Name,
    Size,
    Packed,
    Ratio,
    Method,
    Modified,
}

#[derive(Debug, Clone)]
struct DisplayRow {
    key: String,
    name: String,
    is_dir: bool,
    size: u64,
    packed: Option<u64>,
    method: String,
    modified_unix: Option<i64>,
    encrypted: bool,
    is_archive_file: bool,
}

#[derive(Debug, Clone)]
enum BrowserMode {
    Local(PathBuf),
    Archive {
        archive_path: PathBuf,
        inner_dir: String,
        info: ArchiveInfo,
        entries: Vec<ArchiveEntry>,
        password: Option<String>,
    },
}

enum WorkerMsg {
    Progress(ProgressUpdate),
    OpenedArchive {
        archive_path: PathBuf,
        info: ArchiveInfo,
        entries: Vec<ArchiveEntry>,
        password: Option<String>,
    },
    Created(PathBuf),
    Extracted {
        count: usize,
        dest: PathBuf,
        open_after: bool,
    },
    Tested(TestReport),
    Searched(Vec<SearchMatch>),
    PreviewLoaded {
        entry_path: String,
        total_size: u64,
        is_binary: bool,
        text: String,
    },
    Converted(PathBuf),
    Benchmarked(BenchmarkReport),
    NeedsPassword {
        archive_path: PathBuf,
        err: String,
    },
    Error(String),
}

struct CrabpackApp {
    mode: BrowserMode,
    rows: Vec<DisplayRow>,
    selected: HashSet<String>,
    selection_anchor: Option<usize>,
    sort_col: SortCol,
    sort_asc: bool,
    filter_text: String,
    address_input: String,
    last_viewport_size: egui::Vec2,
    last_table_width: f32,
    resize_settle_frames: u8,

    favorites: Vec<PathBuf>,
    drives: Vec<PathBuf>,
    gov: ResourceGovernor,

    theme: ThemeKind,
    settings: SettingsModalState,
    create_modal: CreateModalState,
    extract_modal: ExtractModalState,
    find_modal: FindModalState,
    convert_modal: ConvertModalState,
    password_modal: PasswordModalState,
    preview_modal: PreviewModalState,
    install_modal: InstallModalState,
    accepted_agreement: bool,
    agreement_open: bool,
    pending_startup: Option<StartupAction>,
    logo_tex: Option<egui::TextureHandle>,
    icon_tex: Option<egui::TextureHandle>,
    splash_active: bool,
    splash_started: Instant,
    splash_duration: Duration,
    about_open: bool,
    info_open: bool,
    bench_open: bool,
    bench_report: Option<BenchmarkReport>,
    test_open: bool,
    test_report: Option<TestReport>,

    tx: Sender<WorkerMsg>,
    rx: Receiver<WorkerMsg>,
    busy: bool,
    busy_label: String,
    job_started_at: Option<Instant>,
    last_progress: Option<ProgressUpdate>,
    cancel_token: Option<CancelToken>,
    status_message: String,
    status_is_error: bool,
}

impl CrabpackApp {
    fn new(cc: &eframe::CreationContext<'_>, startup: StartupAction) -> Self {
        let saved = load_persisted_settings();
        let gov = ResourceGovernor::detect(
            saved.as_ref().map(|s| s.eco_mode).unwrap_or(false),
            saved.as_ref().map(|s| s.max_threads),
        );
        let theme = saved.as_ref().map(|s| s.theme).unwrap_or(ThemeKind::Midnight);
        let eco_mode = saved.as_ref().map(|s| s.eco_mode).unwrap_or(gov.eco_mode);
        let accepted_agreement = saved
            .as_ref()
            .map(|s| s.accepted_agreement)
            .unwrap_or(false);
        let max_threads = saved
            .as_ref()
            .map(|s| s.max_threads.clamp(1, gov.logical_cpus.max(1)))
            .unwrap_or(gov.max_threads);
        let default_format = saved
            .as_ref()
            .map(|s| s.default_format)
            .unwrap_or(ArchiveFormat::SevenZ);
        let default_level = saved
            .as_ref()
            .map(|s| s.default_level)
            .unwrap_or(CompressionLevel::Normal);

        apply_theme(&cc.egui_ctx, theme, eco_mode);
        let logo_tex = load_png_texture(&cc.egui_ctx, "crabpack_brand_logo", LOGO_SPLASH_PNG);
        let icon_tex = load_png_texture(&cc.egui_ctx, "crabpack_brand_icon", LOGO_ICON_PNG);
        let splash_duration = if eco_mode {
            Duration::from_millis(650)
        } else {
            Duration::from_millis(1250)
        };
        let show_splash = matches!(startup, StartupAction::None);

        let (tx, rx) = mpsc::channel();
        let mut start_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("C:\\"));
        if let StartupAction::Pack(ref inputs) = startup
            && let Some(p) = inputs.first().and_then(|f| f.parent())
        {
            start_dir = p.to_path_buf();
        }
        let drives = detect_windows_drives();
        let mut favorites = Vec::new();
        if let Ok(home) = std::env::var("USERPROFILE") {
            let h = PathBuf::from(home);
            for sub in ["Desktop", "Downloads", "Documents"] {
                let p = h.join(sub);
                if p.exists() {
                    favorites.push(p);
                }
            }
        }

        let mut app = Self {
            mode: BrowserMode::Local(start_dir.clone()),
            rows: Vec::new(),
            selected: HashSet::new(),
            selection_anchor: None,
            sort_col: SortCol::Name,
            sort_asc: true,
            filter_text: String::new(),
            address_input: start_dir.display().to_string(),
            last_viewport_size: egui::Vec2::ZERO,
            last_table_width: 0.0,
            resize_settle_frames: 0,
            favorites,
            drives,
            gov,
            theme,
            settings: SettingsModalState {
                open: false,
                theme,
                eco_mode,
                default_format,
                default_level,
                max_threads,
            },
            create_modal: CreateModalState {
                format: default_format,
                level: default_level,
                threads: max_threads,
                ..Default::default()
            },
            extract_modal: ExtractModalState::default(),
            find_modal: FindModalState::default(),
            convert_modal: ConvertModalState::default(),
            password_modal: PasswordModalState::default(),
            preview_modal: PreviewModalState::default(),
            install_modal: InstallModalState {
                agreed_terms: accepted_agreement,
                ..Default::default()
            },
            accepted_agreement,
            agreement_open: !accepted_agreement && matches!(startup, StartupAction::None),
            pending_startup: (!matches!(startup, StartupAction::None)).then_some(startup),
            logo_tex,
            icon_tex,
            splash_active: show_splash,
            splash_started: Instant::now(),
            splash_duration,
            about_open: false,
            info_open: false,
            bench_open: false,
            bench_report: None,
            test_open: false,
            test_report: None,
            tx,
            rx,
            busy: false,
            busy_label: String::new(),
            job_started_at: None,
            last_progress: None,
            cancel_token: None,
            status_message: format!(
                "Ready | {} | {} threads | {} MiB RAM | Zero Telemetry",
                if eco_mode { "Eco Low-Spec Mode" } else { "High-Throughput Mode" },
                max_threads,
                gov.total_ram_mb
            ),
            status_is_error: false,
        };

        app.refresh_rows();
        app
    }

    fn apply_startup_action(&mut self, action: StartupAction, ctx: &egui::Context) {
        match action {
            StartupAction::None => {}
            StartupAction::Open(p) => {
                if p.is_dir() {
                    self.navigate_local(p);
                } else if p.is_file() {
                    self.open_archive_async(p, None, ctx);
                }
            }
            StartupAction::Pack(inputs) => {
                if !inputs.is_empty() {
                    let fmt = self.settings.default_format;
                    self.create_modal.output_path =
                        default_output_for_inputs(&inputs, fmt).display().to_string();
                    self.create_modal.inputs = inputs;
                    self.create_modal.format = fmt;
                    self.create_modal.level = self.settings.default_level;
                    self.create_modal.threads = self.settings.max_threads;
                    self.create_modal.open = true;
                }
            }
            StartupAction::QuickPack(input, fmt) => {
                if let Some(parent) = input.parent() {
                    self.navigate_local(parent.to_path_buf());
                }
                let out = default_output_for_inputs(&[input.clone()], fmt);
                self.create_modal.inputs = vec![input];
                self.create_modal.output_path = out.display().to_string();
                self.create_modal.format = fmt;
                self.create_modal.level = self.settings.default_level;
                self.create_modal.threads = self.settings.max_threads;
                self.start_create_job(ctx);
            }
            StartupAction::ExtractHere(arc) => {
                if let Some(parent) = arc.parent() {
                    let p = parent.to_path_buf();
                    self.navigate_local(p.clone());
                    self.start_quick_extract(arc, p, ctx);
                }
            }
            StartupAction::ExtractDir(arc) => {
                if let Some(parent) = arc.parent() {
                    let fname = arc.file_name().and_then(|s| s.to_str()).unwrap_or("extracted");
                    let dest = parent.join(strip_archive_ext(fname));
                    self.navigate_local(parent.to_path_buf());
                    self.start_quick_extract(arc, dest, ctx);
                }
            }
            StartupAction::ExtractDialog(arc) => {
                if let Some(parent) = arc.parent() {
                    self.navigate_local(parent.to_path_buf());
                }
                let fname = arc.file_name().and_then(|s| s.to_str()).unwrap_or("extracted");
                let dest = arc
                    .parent()
                    .unwrap_or_else(|| Path::new("."))
                    .join(strip_archive_ext(fname));
                self.extract_modal.archive_path = arc;
                self.extract_modal.dest_dir = dest.display().to_string();
                self.extract_modal.selected_only = false;
                self.extract_modal.open = true;
            }
            StartupAction::Test(arc) => {
                if let Some(parent) = arc.parent() {
                    self.navigate_local(parent.to_path_buf());
                }
                self.busy = true;
                self.busy_label = "Testing integrity".into();
                self.job_started_at = Some(Instant::now());
                let cancel = CancelToken::new();
                self.cancel_token = Some(cancel.clone());
                let cb = self.make_progress_cb(ctx);
                let tx = self.tx.clone();
                let ctx_c = ctx.clone();
                std::thread::spawn(move || {
                    match test_archive(&arc, None, Some(&cb), Some(&cancel)) {
                        Ok(rep) => {
                            let _ = tx.send(WorkerMsg::Tested(rep));
                        }
                        Err(e) => {
                            let _ = tx.send(WorkerMsg::Error(e.to_string()));
                        }
                    }
                    ctx_c.request_repaint();
                });
            }
            StartupAction::SetupDialog => {
                self.install_modal.open = true;
            }
            StartupAction::Install(scope) => {
                self.install_modal.scope = scope;
                self.install_modal.install_dir =
                    crabpack_core::windows_shell::default_install_dir(scope)
                        .display()
                        .to_string();
                self.install_modal.agreed_terms = true;
                self.accepted_agreement = true;
                save_persisted_settings(&self.settings, true);
                self.run_install_from_modal();
                self.install_modal.open = true;
            }
            StartupAction::Uninstall => {
                let _ = uninstall_windows_integration(InstallScope::CurrentUser);
                let _ = uninstall_windows_integration(InstallScope::SystemWide);
                self.status_message = "Removed CrabPack Windows shell integration & context menus.".into();
                self.status_is_error = false;
                self.install_modal.status = Some((
                    true,
                    "Uninstalled Windows Explorer context menu & file associations.".into(),
                ));
                self.install_modal.open = true;
            }
        }
    }

    fn run_install_from_modal(&mut self) {
        if self.install_modal.scope == InstallScope::SystemWide && !is_process_elevated() {
            if let Ok(cur_exe) = std::env::current_exe() {
                match relaunch_elevated(&cur_exe, "--install-system") {
                    Ok(()) => {
                        self.install_modal.status = Some((
                            true,
                            "Launched elevated UAC installer window to finish System-Wide installation.".into(),
                        ));
                    }
                    Err(e) => {
                        self.install_modal.status = Some((false, e.to_string()));
                    }
                }
            }
            return;
        }

        let cfg = ShellInstallConfig {
            scope: self.install_modal.scope,
            install_dir: PathBuf::from(self.install_modal.install_dir.trim()),
            context_menu: self.install_modal.context_menu,
            file_associations: self.install_modal.file_associations,
            add_to_path: self.install_modal.add_to_path,
            start_menu_shortcut: self.install_modal.start_menu_shortcut,
            desktop_shortcut: self.install_modal.desktop_shortcut,
        };
        let Ok(cur_exe) = std::env::current_exe() else {
            self.install_modal.status = Some((false, "Could not locate current executable path.".into()));
            return;
        };
        let sibling_cli = cur_exe
            .parent()
            .map(|p| p.join("crabpack.exe"))
            .filter(|p| p.is_file());

        match install_windows_integration(
            &cfg,
            Ok(&cur_exe),
            sibling_cli.as_deref().map(Ok),
            LOGO_ICO_BYTES,
        ) {
            Ok(rep) => {
                self.accepted_agreement = true;
                save_persisted_settings(&self.settings, true);
                let msg = format!(
                    "Installed to {} | Context Menu: {} | {} file associations",
                    rep.install_dir.display(),
                    if rep.context_menu_registered { "Active" } else { "Skipped" },
                    rep.associations_registered
                );
                self.status_message = msg.clone();
                self.status_is_error = false;
                self.install_modal.status = Some((true, msg));
            }
            Err(e) => {
                self.status_message = format!("Install error: {e}");
                self.status_is_error = true;
                self.install_modal.status = Some((false, e.to_string()));
            }
        }
    }

    fn navigate_local(&mut self, path: PathBuf) {
        self.mode = BrowserMode::Local(path.clone());
        self.address_input = path.display().to_string();
        self.selected.clear();
        self.selection_anchor = None;
        self.refresh_rows();
    }

    fn navigate_up(&mut self) {
        match &self.mode {
            BrowserMode::Local(dir) => {
                if let Some(parent) = dir.parent() {
                    self.navigate_local(parent.to_path_buf());
                }
            }
            BrowserMode::Archive {
                archive_path,
                inner_dir,
                ..
            } => {
                if inner_dir.is_empty() {
                    let parent = archive_path
                        .parent()
                        .unwrap_or_else(|| Path::new("."))
                        .to_path_buf();
                    self.navigate_local(parent);
                } else {
                    let trimmed = inner_dir.trim_end_matches('/');
                    let next_inner = match trimmed.rfind('/') {
                        Some(pos) => format!("{}/", &trimmed[..pos]),
                        None => String::new(),
                    };
                    if let BrowserMode::Archive { inner_dir, .. } = &mut self.mode {
                        *inner_dir = next_inner;
                    }
                    self.selected.clear();
                    self.refresh_rows();
                }
            }
        }
    }

    fn refresh_rows(&mut self) {
        let filter = self.filter_text.to_ascii_lowercase();
        let mut rows = Vec::new();

        match &self.mode {
            BrowserMode::Local(dir) => {
                self.address_input = dir.display().to_string();
                if let Ok(read_dir) = std::fs::read_dir(dir) {
                    for entry in read_dir.flatten() {
                        let path = entry.path();
                        let name = entry.file_name().to_string_lossy().to_string();
                        if !filter.is_empty() && !name.to_ascii_lowercase().contains(&filter) {
                            continue;
                        }
                        let Ok(meta) = entry.metadata() else { continue };
                        let is_dir = meta.is_dir();
                        let fmt = if is_dir {
                            ArchiveFormat::Unknown
                        } else {
                            ArchiveFormat::from_path(&path)
                        };
                        let is_arc = !is_dir && fmt != ArchiveFormat::Unknown;
                        let modified_unix = meta
                            .modified()
                            .ok()
                            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                            .map(|d| d.as_secs() as i64);
                        rows.push(DisplayRow {
                            key: path.display().to_string(),
                            name,
                            is_dir,
                            size: if is_dir { 0 } else { meta.len() },
                            packed: None,
                            method: if is_dir {
                                "Folder".into()
                            } else if is_arc {
                                fmt.display_name().into()
                            } else {
                                path.extension()
                                    .and_then(|e| e.to_str())
                                    .map(|e| e.to_ascii_uppercase())
                                    .unwrap_or_else(|| "File".into())
                            },
                            modified_unix,
                            encrypted: false,
                            is_archive_file: is_arc,
                        });
                    }
                }
            }
            BrowserMode::Archive {
                archive_path,
                inner_dir,
                entries,
                ..
            } => {
                self.address_input = if inner_dir.is_empty() {
                    archive_path.display().to_string()
                } else {
                    format!("{} :: {}", archive_path.display(), inner_dir.trim_end_matches('/'))
                };

                let prefix = inner_dir.as_str();
                let mut seen_dirs: BTreeSet<String> = BTreeSet::new();

                for e in entries {
                    let norm = e.path.replace('\\', "/");
                    let trimmed = norm.trim_start_matches('/');
                    if !trimmed.starts_with(prefix) {
                        continue;
                    }
                    let rest = &trimmed[prefix.len()..];
                    if rest.is_empty() {
                        continue;
                    }

                    if let Some(slash) = rest.find('/') {
                        let sub = &rest[..slash];
                        if !sub.is_empty() && seen_dirs.insert(sub.to_string()) {
                            if !filter.is_empty() && !sub.to_ascii_lowercase().contains(&filter) {
                                continue;
                            }
                            let key = format!("{prefix}{sub}/");
                            rows.push(DisplayRow {
                                key,
                                name: sub.to_string(),
                                is_dir: true,
                                size: 0,
                                packed: None,
                                method: "Folder".into(),
                                modified_unix: e.modified_unix,
                                encrypted: false,
                                is_archive_file: false,
                            });
                        }
                    } else if !e.is_dir {
                        if !filter.is_empty() && !rest.to_ascii_lowercase().contains(&filter) {
                            continue;
                        }
                        rows.push(DisplayRow {
                            key: trimmed.to_string(),
                            name: rest.to_string(),
                            is_dir: false,
                            size: e.size,
                            packed: e.packed_size,
                            method: e.method.clone(),
                            modified_unix: e.modified_unix,
                            encrypted: e.encrypted,
                            is_archive_file: false,
                        });
                    }
                }
            }
        }

        let asc = self.sort_asc;
        let col = self.sort_col;
        rows.sort_by(|a, b| {
            match (a.is_dir, b.is_dir) {
                (true, false) => return std::cmp::Ordering::Less,
                (false, true) => return std::cmp::Ordering::Greater,
                _ => {}
            }
            let ord = match col {
                SortCol::Name => a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()),
                SortCol::Size => a.size.cmp(&b.size),
                SortCol::Packed => a.packed.unwrap_or(0).cmp(&b.packed.unwrap_or(0)),
                SortCol::Ratio => ratio_val(a).total_cmp(&ratio_val(b)),
                SortCol::Method => a.method.cmp(&b.method),
                SortCol::Modified => a.modified_unix.unwrap_or(0).cmp(&b.modified_unix.unwrap_or(0)),
            };
            if asc { ord } else { ord.reverse() }
        });

        self.rows = rows;
    }

    fn make_progress_cb(&self, ctx: &egui::Context) -> ProgressCallback {
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        let last_emit = Arc::new(Mutex::new(None::<Instant>));
        Arc::new(move |u| {
            let mut guard = last_emit.lock().unwrap();
            let should_send = match *guard {
                None => true,
                Some(prev) => prev.elapsed() >= Duration::from_millis(35) || u.stage == "Done",
            };
            if should_send {
                *guard = Some(Instant::now());
                let _ = tx.send(WorkerMsg::Progress(u));
                ctx.request_repaint();
            }
        })
    }

    fn open_archive_async(&mut self, path: PathBuf, password: Option<String>, ctx: &egui::Context) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.busy_label = format!("Opening {}", path.file_name().unwrap_or_default().to_string_lossy());
        self.last_progress = None;
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            match inspect_and_list(&path, password.as_deref()) {
                Ok((info, entries)) => {
                    let _ = tx.send(WorkerMsg::OpenedArchive {
                        archive_path: path,
                        info,
                        entries,
                        password,
                    });
                }
                Err(crabpack_core::CrabError::Encrypted(msg)) => {
                    let _ = tx.send(WorkerMsg::NeedsPassword {
                        archive_path: path,
                        err: msg,
                    });
                }
                Err(e) => {
                    let _ = tx.send(WorkerMsg::Error(e.to_string()));
                }
            }
            ctx.request_repaint();
        });
    }

    fn open_create_modal_from_selection(&mut self) {
        let BrowserMode::Local(dir) = &self.mode else {
            self.status_message = "Navigate to a local folder to pack files.".into();
            self.status_is_error = true;
            return;
        };
        let mut inputs: Vec<PathBuf> = self.selected.iter().map(PathBuf::from).collect();
        if inputs.is_empty()
            && let Some(picked) = rfd::FileDialog::new().set_directory(dir).pick_files()
        {
            inputs = picked;
        }
        if inputs.is_empty() {
            return;
        }
        let fmt = self.settings.default_format;
        let out = default_output_for_inputs(&inputs, fmt);
        self.create_modal.inputs = inputs;
        self.create_modal.output_path = out.display().to_string();
        self.create_modal.format = fmt;
        self.create_modal.level = self.settings.default_level;
        self.create_modal.threads = self.settings.max_threads;
        self.create_modal.open = true;
    }

    fn open_extract_modal(&mut self) {
        let archive_path = match &self.mode {
            BrowserMode::Archive { archive_path, .. } => archive_path.clone(),
            BrowserMode::Local(_) => {
                if let Some(first) = self
                    .rows
                    .iter()
                    .find(|r| self.selected.contains(&r.key) && r.is_archive_file)
                {
                    PathBuf::from(&first.key)
                } else if let Some(p) = rfd::FileDialog::new().pick_file() {
                    p
                } else {
                    return;
                }
            }
        };
        let fname = archive_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("extracted");
        let stem = strip_archive_ext(fname);
        let dest = archive_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(stem);
        self.extract_modal.archive_path = archive_path;
        self.extract_modal.dest_dir = dest.display().to_string();
        self.extract_modal.selected_only =
            matches!(self.mode, BrowserMode::Archive { .. }) && !self.selected.is_empty();
        self.extract_modal.open = true;
    }

    fn start_create_job(&mut self, ctx: &egui::Context) {
        if self.busy || self.create_modal.inputs.is_empty() {
            return;
        }
        let out = PathBuf::from(self.create_modal.output_path.trim());
        let inputs = self.create_modal.inputs.clone();
        let excludes: Vec<String> = self
            .create_modal
            .exclude_patterns
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let opts = CreateOptions {
            format: self.create_modal.format,
            level: self.create_modal.level,
            cpk_codec: self.create_modal.cpk_codec,
            solid: self.create_modal.solid,
            smart_order: self.create_modal.smart_order,
            password: (!self.create_modal.password.is_empty()).then(|| self.create_modal.password.clone()),
            encrypt_headers: self.create_modal.encrypt_headers,
            recovery_parity: self.create_modal.recovery_parity,
            comment: (!self.create_modal.comment.is_empty()).then(|| self.create_modal.comment.clone()),
            threads: Some(self.create_modal.threads),
            eco_mode: self.settings.eco_mode,
            exclude_patterns: excludes,
        };
        self.create_modal.open = false;
        self.busy = true;
        self.busy_label = format!("Packing {}", out.file_name().unwrap_or_default().to_string_lossy());
        self.job_started_at = Some(Instant::now());
        self.last_progress = Some(ProgressUpdate {
            stage: "Preparing".into(),
            current_item: out.file_name().unwrap_or_default().to_string_lossy().into_owned(),
            items_done: 0,
            items_total: inputs.len(),
            bytes_done: 0,
            bytes_total: 0,
            speed_bps: 0.0,
            elapsed_secs: 0.0,
            eta_secs: None,
        });
        let cancel = CancelToken::new();
        self.cancel_token = Some(cancel.clone());
        let cb = self.make_progress_cb(ctx);
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        ctx.request_repaint();

        std::thread::spawn(move || {
            match create_archive(&inputs, &out, &opts, Some(&cb), Some(&cancel)) {
                Ok(()) => {
                    let _ = tx.send(WorkerMsg::Created(out));
                }
                Err(e) => {
                    let _ = tx.send(WorkerMsg::Error(e.to_string()));
                }
            }
            ctx.request_repaint();
        });
    }

    fn start_extract_job(&mut self, ctx: &egui::Context) {
        if self.busy {
            return;
        }
        let arc = self.extract_modal.archive_path.clone();
        let dest = PathBuf::from(self.extract_modal.dest_dir.trim());
        let selected_entries = if self.extract_modal.selected_only && !self.selected.is_empty() {
            Some(self.selected.iter().cloned().collect())
        } else {
            None
        };
        let opts = ExtractOptions {
            password: (!self.extract_modal.password.is_empty())
                .then(|| self.extract_modal.password.clone()),
            overwrite: self.extract_modal.overwrite,
            full_paths: self.extract_modal.full_paths,
            keep_broken: self.extract_modal.keep_broken,
            selected_entries,
            max_total_bytes: None,
            eco_mode: self.settings.eco_mode,
        };
        let open_after = self.extract_modal.open_after;
        self.extract_modal.open = false;
        self.busy = true;
        self.busy_label = format!("Extracting {}", arc.file_name().unwrap_or_default().to_string_lossy());
        self.job_started_at = Some(Instant::now());
        self.last_progress = Some(ProgressUpdate {
            stage: "Extracting".into(),
            current_item: arc.file_name().unwrap_or_default().to_string_lossy().into_owned(),
            items_done: 0,
            items_total: 0,
            bytes_done: 0,
            bytes_total: 0,
            speed_bps: 0.0,
            elapsed_secs: 0.0,
            eta_secs: None,
        });
        let cancel = CancelToken::new();
        self.cancel_token = Some(cancel.clone());
        let cb = self.make_progress_cb(ctx);
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        ctx.request_repaint();

        std::thread::spawn(move || {
            match extract_archive(&arc, &dest, &opts, Some(&cb), Some(&cancel)) {
                Ok(count) => {
                    let _ = tx.send(WorkerMsg::Extracted {
                        count,
                        dest,
                        open_after,
                    });
                }
                Err(e) => {
                    let _ = tx.send(WorkerMsg::Error(e.to_string()));
                }
            }
            ctx.request_repaint();
        });
    }

    fn start_quick_extract(&mut self, archive_path: PathBuf, dest: PathBuf, ctx: &egui::Context) {
        if self.busy {
            return;
        }
        let opts = ExtractOptions {
            eco_mode: self.settings.eco_mode,
            ..Default::default()
        };
        self.busy = true;
        self.busy_label = format!(
            "Extracting {}",
            archive_path.file_name().unwrap_or_default().to_string_lossy()
        );
        self.job_started_at = Some(Instant::now());
        self.last_progress = Some(ProgressUpdate {
            stage: "Extracting".into(),
            current_item: archive_path.file_name().unwrap_or_default().to_string_lossy().into_owned(),
            items_done: 0,
            items_total: 0,
            bytes_done: 0,
            bytes_total: 0,
            speed_bps: 0.0,
            elapsed_secs: 0.0,
            eta_secs: None,
        });
        let cancel = CancelToken::new();
        self.cancel_token = Some(cancel.clone());
        let cb = self.make_progress_cb(ctx);
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        ctx.request_repaint();

        std::thread::spawn(move || {
            match extract_archive(&archive_path, &dest, &opts, Some(&cb), Some(&cancel)) {
                Ok(count) => {
                    let _ = tx.send(WorkerMsg::Extracted {
                        count,
                        dest,
                        open_after: false,
                    });
                }
                Err(e) => {
                    let _ = tx.send(WorkerMsg::Error(e.to_string()));
                }
            }
            ctx.request_repaint();
        });
    }

    fn start_preview_job(&mut self, entry_path: String, size: u64, ctx: &egui::Context) {
        let BrowserMode::Archive {
            archive_path,
            password,
            ..
        } = &self.mode
        else {
            return;
        };
        if self.busy {
            return;
        }
        let arc = archive_path.clone();
        let pw = password.clone();
        let eco = self.settings.eco_mode;
        self.busy = true;
        self.busy_label = format!("Loading preview for {entry_path}");
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        ctx.request_repaint();

        std::thread::spawn(move || {
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let stage = std::env::temp_dir().join(format!("crabpack_prev_{}_{}", std::process::id(), nonce));
            let opts = ExtractOptions {
                password: pw,
                full_paths: true,
                selected_entries: Some(vec![entry_path.clone()]),
                eco_mode: eco,
                ..Default::default()
            };
            let res = (|| -> Result<(bool, String), String> {
                extract_archive(&arc, &stage, &opts, None, None).map_err(|e| e.to_string())?;
                let mut found: Option<PathBuf> = None;
                let mut stack = vec![stage.clone()];
                while let Some(dir) = stack.pop() {
                    if let Ok(rd) = std::fs::read_dir(&dir) {
                        for ent in rd.flatten() {
                            let p = ent.path();
                            if p.is_dir() {
                                stack.push(p);
                            } else {
                                found = Some(p);
                                break;
                            }
                        }
                    }
                    if found.is_some() {
                        break;
                    }
                }
                let Some(file_path) = found else {
                    return Err(format!("could not locate extracted preview for '{entry_path}'"));
                };
                use std::io::Read;
                let mut f = std::fs::File::open(&file_path).map_err(|e| e.to_string())?;
                let mut buf = vec![0u8; 128 * 1024];
                let n = f.read(&mut buf).map_err(|e| e.to_string())?;
                buf.truncate(n);
                let is_bin = buf.iter().take(4096).any(|&b| b == 0)
                    || std::str::from_utf8(&buf).is_err();
                let text = if is_bin {
                    format_hex_dump(&buf[..buf.len().min(8 * 1024)])
                } else {
                    let mut s = String::from_utf8_lossy(&buf).into_owned();
                    if size > buf.len() as u64 {
                        s.push_str("\n\n--- [Preview truncated at 128 KiB] ---");
                    }
                    s
                };
                Ok((is_bin, text))
            })();
            let _ = std::fs::remove_dir_all(&stage);
            match res {
                Ok((is_binary, text)) => {
                    let _ = tx.send(WorkerMsg::PreviewLoaded {
                        entry_path,
                        total_size: size,
                        is_binary,
                        text,
                    });
                }
                Err(e) => {
                    let _ = tx.send(WorkerMsg::Error(e));
                }
            }
            ctx.request_repaint();
        });
    }

    fn start_test_job(&mut self, ctx: &egui::Context) {
        if self.busy {
            return;
        }
        let (arc, pw) = match &self.mode {
            BrowserMode::Archive {
                archive_path,
                password,
                ..
            } => (archive_path.clone(), password.clone()),
            BrowserMode::Local(_) => {
                if let Some(r) = self.rows.iter().find(|r| self.selected.contains(&r.key) && r.is_archive_file) {
                    (PathBuf::from(&r.key), None)
                } else {
                    return;
                }
            }
        };
        self.busy = true;
        self.busy_label = "Testing integrity".into();
        self.job_started_at = Some(Instant::now());
        self.last_progress = Some(ProgressUpdate {
            stage: "Testing".into(),
            current_item: arc.file_name().unwrap_or_default().to_string_lossy().into_owned(),
            items_done: 0,
            items_total: 0,
            bytes_done: 0,
            bytes_total: 0,
            speed_bps: 0.0,
            elapsed_secs: 0.0,
            eta_secs: None,
        });
        let cancel = CancelToken::new();
        self.cancel_token = Some(cancel.clone());
        let cb = self.make_progress_cb(ctx);
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        ctx.request_repaint();
        std::thread::spawn(move || {
            match test_archive(&arc, pw.as_deref(), Some(&cb), Some(&cancel)) {
                Ok(rep) => {
                    let _ = tx.send(WorkerMsg::Tested(rep));
                }
                Err(e) => {
                    let _ = tx.send(WorkerMsg::Error(e.to_string()));
                }
            }
            ctx.request_repaint();
        });
    }

    fn start_search_job(&mut self, ctx: &egui::Context) {
        let BrowserMode::Archive {
            archive_path,
            password,
            ..
        } = &self.mode
        else {
            return;
        };
        let arc = archive_path.clone();
        let pw = if !self.find_modal.password.is_empty() {
            Some(self.find_modal.password.clone())
        } else {
            password.clone()
        };
        let opts = SearchOptions {
            query: self.find_modal.query.clone(),
            case_sensitive: self.find_modal.case_sensitive,
            hex_mode: self.find_modal.hex_mode,
            password: pw,
            max_matches: 200,
        };
        self.busy = true;
        self.busy_label = "Searching archive".into();
        let cancel = CancelToken::new();
        self.cancel_token = Some(cancel.clone());
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            match search_archive(&arc, &opts, Some(&cancel)) {
                Ok(hits) => {
                    let _ = tx.send(WorkerMsg::Searched(hits));
                }
                Err(e) => {
                    let _ = tx.send(WorkerMsg::Error(e.to_string()));
                }
            }
            ctx.request_repaint();
        });
    }

    fn start_convert_job(&mut self, ctx: &egui::Context) {
        if self.busy {
            return;
        }
        let src = self.convert_modal.source_archive.clone();
        let dest = PathBuf::from(self.convert_modal.dest_path.trim());
        let src_pw = (!self.convert_modal.src_password.is_empty())
            .then(|| self.convert_modal.src_password.clone());
        let opts = CreateOptions {
            format: self.convert_modal.format,
            level: self.convert_modal.level,
            password: (!self.convert_modal.dest_password.is_empty())
                .then(|| self.convert_modal.dest_password.clone()),
            eco_mode: self.settings.eco_mode,
            threads: Some(self.settings.max_threads),
            ..Default::default()
        };
        self.convert_modal.open = false;
        self.busy = true;
        self.busy_label = "Converting archive".into();
        self.job_started_at = Some(Instant::now());
        self.last_progress = Some(ProgressUpdate {
            stage: "Converting".into(),
            current_item: src.file_name().unwrap_or_default().to_string_lossy().into_owned(),
            items_done: 0,
            items_total: 0,
            bytes_done: 0,
            bytes_total: 0,
            speed_bps: 0.0,
            elapsed_secs: 0.0,
            eta_secs: None,
        });
        let cancel = CancelToken::new();
        self.cancel_token = Some(cancel.clone());
        let cb = self.make_progress_cb(ctx);
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        ctx.request_repaint();
        std::thread::spawn(move || {
            match convert_archive(&src, &dest, src_pw.as_deref(), &opts, Some(&cb), Some(&cancel)) {
                Ok(()) => {
                    let _ = tx.send(WorkerMsg::Converted(dest));
                }
                Err(e) => {
                    let _ = tx.send(WorkerMsg::Error(e.to_string()));
                }
            }
            ctx.request_repaint();
        });
    }

    fn start_benchmark_job(&mut self, ctx: &egui::Context) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.busy_label = "Running benchmark".into();
        let eco = self.settings.eco_mode;
        let threads = Some(self.settings.max_threads);
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            match run_benchmark(eco, threads) {
                Ok(rep) => {
                    let _ = tx.send(WorkerMsg::Benchmarked(rep));
                }
                Err(e) => {
                    let _ = tx.send(WorkerMsg::Error(e.to_string()));
                }
            }
            ctx.request_repaint();
        });
    }

    fn poll_worker(&mut self) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                WorkerMsg::Progress(u) => {
                    self.last_progress = Some(u);
                }
                WorkerMsg::OpenedArchive {
                    archive_path,
                    info,
                    entries,
                    password,
                } => {
                    self.job_started_at = None;
                    self.busy = false;
                    self.cancel_token = None;
                    self.status_is_error = false;
                    self.status_message = format!(
                        "Opened {} ({} | {} files | {:.1}% ratio)",
                        archive_path.file_name().unwrap_or_default().to_string_lossy(),
                        info.format.display_name(),
                        info.file_count,
                        info.compression_ratio()
                    );
                    self.mode = BrowserMode::Archive {
                        archive_path,
                        inner_dir: String::new(),
                        info,
                        entries,
                        password,
                    };
                    self.selected.clear();
                    self.refresh_rows();
                }
                WorkerMsg::Created(out) => {
                    let elapsed = self
                        .job_started_at
                        .take()
                        .map(|t| format_duration(t.elapsed().as_secs_f64()));
                    self.busy = false;
                    self.cancel_token = None;
                    self.last_progress = None;
                    self.status_is_error = false;
                    self.status_message = match elapsed {
                        Some(el) => format!("Created {} in {el}", out.display()),
                        None => format!("Created {}", out.display()),
                    };
                    self.refresh_rows();
                }
                WorkerMsg::Extracted {
                    count,
                    dest,
                    open_after,
                } => {
                    let elapsed = self
                        .job_started_at
                        .take()
                        .map(|t| format_duration(t.elapsed().as_secs_f64()));
                    self.busy = false;
                    self.cancel_token = None;
                    self.last_progress = None;
                    self.status_is_error = false;
                    self.status_message = match elapsed {
                        Some(el) => format!("Extracted {count} file(s) to {} in {el}", dest.display()),
                        None => format!("Extracted {count} file(s) to {}", dest.display()),
                    };
                    if open_after {
                        self.navigate_local(dest);
                    } else {
                        self.refresh_rows();
                    }
                }
                WorkerMsg::Tested(rep) => {
                    self.job_started_at = None;
                    self.busy = false;
                    self.cancel_token = None;
                    self.last_progress = None;
                    self.status_is_error = !rep.failed_entries.is_empty();
                    self.status_message = format!(
                        "Test complete: {}/{} verified in {} ms",
                        rep.verified_entries, rep.total_entries, rep.elapsed_ms
                    );
                    self.test_report = Some(rep);
                    self.test_open = true;
                }
                WorkerMsg::Searched(hits) => {
                    self.job_started_at = None;
                    self.busy = false;
                    self.cancel_token = None;
                    self.status_is_error = false;
                    self.status_message = format!("Search found {} match(es)", hits.len());
                    self.find_modal.results = hits;
                    self.find_modal.searched = true;
                }
                WorkerMsg::PreviewLoaded {
                    entry_path,
                    total_size,
                    is_binary,
                    text,
                } => {
                    self.job_started_at = None;
                    self.busy = false;
                    self.cancel_token = None;
                    self.preview_modal = PreviewModalState {
                        open: true,
                        entry_path,
                        total_size,
                        is_binary,
                        text,
                    };
                }
                WorkerMsg::Converted(dest) => {
                    self.job_started_at = None;
                    self.busy = false;
                    self.cancel_token = None;
                    self.last_progress = None;
                    self.status_is_error = false;
                    self.status_message = format!("Converted archive saved to {}", dest.display());
                    self.refresh_rows();
                }
                WorkerMsg::Benchmarked(rep) => {
                    self.job_started_at = None;
                    self.busy = false;
                    self.status_is_error = false;
                    self.status_message = format!(
                        "Benchmark: {:.1} MiB/s compress | {:.1} MiB/s decompress",
                        rep.multi_compress_mbps, rep.multi_decompress_mbps
                    );
                    self.bench_report = Some(rep);
                }
                WorkerMsg::NeedsPassword { archive_path, err } => {
                    self.job_started_at = None;
                    self.busy = false;
                    self.cancel_token = None;
                    self.password_modal.archive_path = archive_path;
                    self.password_modal.error = Some(err);
                    self.password_modal.open = true;
                }
                WorkerMsg::Error(e) => {
                    self.job_started_at = None;
                    self.busy = false;
                    self.cancel_token = None;
                    self.last_progress = None;
                    self.status_is_error = true;
                    self.status_message = format!("Error: {e}");
                }
            }
        }
    }
}

impl eframe::App for CrabpackApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = &ui.ctx().clone();
        if let Some(act) = self.pending_startup.take() {
            self.apply_startup_action(act, ctx);
        }
        self.poll_worker();

        // Force immediate layout settling across 3 frames whenever window is maximized/resized
        let cur_vp = ui.available_size();
        if (cur_vp.x - self.last_viewport_size.x).abs() > 1.0
            || (cur_vp.y - self.last_viewport_size.y).abs() > 1.0
        {
            self.last_viewport_size = cur_vp;
            self.resize_settle_frames = 3;
        }
        if self.resize_settle_frames > 0 {
            self.resize_settle_frames -= 1;
            ctx.request_repaint();
        }
        if self.busy {
            // Keep spinner & progress bar silky smooth while background task runs.
            ctx.request_repaint_after(Duration::from_millis(50));
        }

        // Handle dropped files (drag & drop onto Crabpack window)
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .map(|f| f.path().to_path_buf())
                .collect()
        });
        if !dropped.is_empty() && !self.busy {
            if dropped.len() == 1
                && dropped[0].is_file()
                && (ArchiveFormat::from_path(&dropped[0]) != ArchiveFormat::Unknown
                    || crabpack_core::formats::detect_archive_format(&dropped[0])
                        .map(|f| f != ArchiveFormat::Unknown)
                        .unwrap_or(false))
            {
                self.open_archive_async(dropped[0].clone(), None, ctx);
            } else {
                let fmt = self.settings.default_format;
                self.create_modal.output_path =
                    default_output_for_inputs(&dropped, fmt).display().to_string();
                self.create_modal.inputs = dropped;
                self.create_modal.format = fmt;
                self.create_modal.level = self.settings.default_level;
                self.create_modal.threads = self.settings.max_threads;
                self.create_modal.open = true;
            }
        }

        // Keyboard shortcuts
        if ctx.input(|i| i.modifiers.ctrl && i.key_pressed(egui::Key::O))
            && let Some(p) = rfd::FileDialog::new().pick_file()
        {
            self.open_archive_async(p, None, ctx);
        }
        if ctx.input(|i| i.modifiers.ctrl && i.key_pressed(egui::Key::F))
            && matches!(self.mode, BrowserMode::Archive { .. })
        {
            self.find_modal.open = true;
        }
        if ctx.input(|i| i.key_pressed(egui::Key::F5)) {
            self.refresh_rows();
        }
        if ctx.input(|i| i.modifiers.ctrl && i.key_pressed(egui::Key::A)) {
            self.selected = self.rows.iter().map(|r| r.key.clone()).collect();
        }
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            self.selected.clear();
            self.selection_anchor = None;
        }

        if ctx.input(|i| i.key_pressed(egui::Key::F1)) {
            self.about_open = !self.about_open;
        }
        if self.splash_active {
            let any_click = ctx.input(|i| i.pointer.any_pressed() || !i.keys_down.is_empty());
            if any_click || self.splash_started.elapsed() >= self.splash_duration {
                self.splash_active = false;
            } else {
                ctx.request_repaint_after(Duration::from_millis(33));
            }
        }

        let pal = palette(self.theme);

        // Top Toolbar
        egui::Panel::top("toolbar").show(ui, |ui| {
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                if let Some(ico) = &self.icon_tex
                    && ui
                        .add(
                            egui::Button::image(
                                egui::Image::new(ico)
                                    .fit_to_exact_size(egui::vec2(20.0, 20.0))
                                    .corner_radius(egui::CornerRadius::same(4)),
                            )
                            .frame(false),
                        )
                        .on_hover_text("About CrabPack — BhumiDesk Expert (F1)")
                        .clicked()
                    {
                        self.about_open = true;
                    }
                if ui
                    .add(
                        egui::Button::new(RichText::new("CRABPACK").strong().size(16.0).color(pal.accent))
                            .frame(false),
                    )
                    .on_hover_text("About CrabPack — BhumiDesk Expert (F1)")
                    .clicked()
                {
                    self.about_open = true;
                }
                ui.separator();

                if ui.button("Open").on_hover_text("Open archive (Ctrl+O)").clicked()
                    && let Some(p) = rfd::FileDialog::new().pick_file()
                {
                    self.open_archive_async(p, None, ctx);
                }

                let in_local = matches!(self.mode, BrowserMode::Local(_));
                if ui
                    .add_enabled(in_local && !self.busy, egui::Button::new("+ Pack"))
                    .on_hover_text("Create archive from selected files")
                    .clicked()
                {
                    self.open_create_modal_from_selection();
                }

                let can_extract = matches!(self.mode, BrowserMode::Archive { .. })
                    || self.rows.iter().any(|r| self.selected.contains(&r.key) && r.is_archive_file);
                if ui
                    .add_enabled(can_extract && !self.busy, egui::Button::new("Extract"))
                    .on_hover_text("Extract archive")
                    .clicked()
                {
                    self.open_extract_modal();
                }

                if ui
                    .add_enabled(can_extract && !self.busy, egui::Button::new("Test"))
                    .on_hover_text("Verify checksums & stream integrity")
                    .clicked()
                {
                    self.start_test_job(ctx);
                }

                let in_archive = matches!(self.mode, BrowserMode::Archive { .. });
                if ui
                    .add_enabled(in_archive && !self.busy, egui::Button::new("Find"))
                    .on_hover_text("Search inside archive without extracting (Ctrl+F)")
                    .clicked()
                {
                    self.find_modal.open = true;
                }

                if ui
                    .add_enabled(in_archive && !self.busy, egui::Button::new("Convert"))
                    .clicked()
                    && let BrowserMode::Archive { archive_path, .. } = &self.mode
                {
                    let fname = archive_path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("converted");
                    let stem = strip_archive_ext(fname);
                    let fmt = self.settings.default_format;
                    let dest = archive_path
                        .parent()
                        .unwrap_or_else(|| Path::new("."))
                        .join(format!("{stem}_converted.{}", fmt.default_extension()));
                    self.convert_modal.source_archive = archive_path.clone();
                    self.convert_modal.dest_path = dest.display().to_string();
                    self.convert_modal.format = fmt;
                    self.convert_modal.level = self.settings.default_level;
                    self.convert_modal.open = true;
                }

                if ui.add_enabled(in_archive, egui::Button::new("Info")).clicked() {
                    self.info_open = true;
                }

                if ui.button("Bench").on_hover_text("CPU/RAM codec benchmark").clicked() {
                    self.bench_open = true;
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("About").on_hover_text("About CrabPack & BhumiDesk Expert (F1)").clicked() {
                        self.about_open = true;
                    }
                    if ui.button("Install / Shell").on_hover_text("One-Click System Install & Windows Context Menu").clicked() {
                        self.install_modal.open = true;
                    }
                    if ui.button("Settings").clicked() {
                        self.settings.open = true;
                    }
                    let eco_lbl = if self.settings.eco_mode {
                        RichText::new("Eco: ON").color(pal.success).strong()
                    } else {
                        RichText::new("Eco: OFF").color(pal.text_muted)
                    };
                    if ui
                        .button(eco_lbl)
                        .on_hover_text("Low-Spec Eco Mode: reduces RAM buffers, thread contention & UI animations")
                        .clicked()
                    {
                        self.settings.eco_mode = !self.settings.eco_mode;
                        self.gov = ResourceGovernor::detect(self.settings.eco_mode, None);
                        self.settings.max_threads = self.gov.max_threads;
                        apply_theme(ctx, self.theme, self.settings.eco_mode);
                        save_persisted_settings(&self.settings, self.accepted_agreement);
                    }
                });
            });

            ui.separator();

            // Navigation, Selection & Filter bar
            ui.horizontal(|ui| {
                if ui.button("Up").on_hover_text("Parent folder / Exit archive").clicked() {
                    self.navigate_up();
                }
                if ui.button("Refresh").on_hover_text("F5").clicked() {
                    self.refresh_rows();
                }
                if ui.button("All").on_hover_text("Select all (Ctrl+A)").clicked() {
                    self.selected = self.rows.iter().map(|r| r.key.clone()).collect();
                }
                if ui
                    .add_enabled(!self.selected.is_empty(), egui::Button::new("Clear"))
                    .on_hover_text("Clear selection (Esc)")
                    .clicked()
                {
                    self.selected.clear();
                    self.selection_anchor = None;
                }

                let addr_w = (ui.available_width() - 215.0).max(120.0);
                let addr_resp = ui.add(
                    egui::TextEdit::singleline(&mut self.address_input).desired_width(addr_w),
                );
                if addr_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    let p = PathBuf::from(self.address_input.trim());
                    if p.is_dir() {
                        self.navigate_local(p);
                    } else if p.is_file() {
                        self.open_archive_async(p, None, ctx);
                    }
                }
                ui.label("Filter:");
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut self.filter_text)
                            .hint_text("Filter names...")
                            .desired_width(145.0),
                    )
                    .changed()
                {
                    self.refresh_rows();
                }
            });
            ui.add_space(4.0);
        });

        // Bottom Status & Live Progress Bar
        egui::Panel::bottom("status_bar").show(ui, |ui| {
            ui.add_space(4.0);
            if self.busy {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(RichText::new(&self.busy_label).strong().color(pal.accent));
                    let live_elapsed = self
                        .job_started_at
                        .map(|t| t.elapsed().as_secs_f64())
                        .unwrap_or_else(|| self.last_progress.as_ref().map(|u| u.elapsed_secs).unwrap_or(0.0));
                    let elapsed_str = format_duration(live_elapsed);

                    if let Some(u) = &self.last_progress {
                        let frac = if u.bytes_total > 0 {
                            (u.bytes_done as f32 / u.bytes_total as f32).clamp(0.0, 1.0)
                        } else if u.items_total > 0 {
                            (u.items_done as f32 / u.items_total as f32).clamp(0.0, 1.0)
                        } else {
                            0.0
                        };
                        let text = if u.bytes_total > 0 {
                            format!(
                                "{:.1}%  ({} / {})  •  {:.1} MiB/s",
                                frac * 100.0,
                                format_bytes(u.bytes_done),
                                format_bytes(u.bytes_total),
                                u.speed_bps / (1024.0 * 1024.0)
                            )
                        } else if u.bytes_done > 0 {
                            format!(
                                "{}  •  {:.1} MiB/s",
                                format_bytes(u.bytes_done),
                                u.speed_bps / (1024.0 * 1024.0)
                            )
                        } else {
                            format!("{}...", u.stage)
                        };
                        ui.add(
                            egui::ProgressBar::new(frac)
                                .desired_width(290.0)
                                .text(text),
                        );
                        let eta_str = u
                            .eta_secs
                            .map(format_duration)
                            .unwrap_or_else(|| "--:--".to_string());
                        ui.label(
                            RichText::new(format!("Elapsed: {elapsed_str}  |  Remaining: {eta_str}"))
                                .monospace()
                                .color(pal.text_primary),
                        );
                        if !u.current_item.is_empty() {
                            ui.label(RichText::new(&u.current_item).color(pal.text_muted));
                        }
                    } else {
                        ui.add(egui::ProgressBar::new(0.0).desired_width(220.0).text("Working..."));
                        ui.label(
                            RichText::new(format!("Elapsed: {elapsed_str}  |  Remaining: --:--"))
                                .monospace()
                                .color(pal.text_primary),
                        );
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if let Some(tok) = &self.cancel_token
                            && ui
                                .button(RichText::new("Cancel").color(pal.danger).strong())
                                .clicked()
                        {
                            tok.cancel();
                        }
                    });
                });
            } else {
                ui.horizontal(|ui| {
                    let msg_color = if self.status_is_error {
                        pal.danger
                    } else {
                        pal.text_muted
                    };
                    ui.label(RichText::new(&self.status_message).color(msg_color));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let sel_bytes: u64 = self
                            .rows
                            .iter()
                            .filter(|r| self.selected.contains(&r.key))
                            .map(|r| r.size)
                            .sum();
                        let sel_info = if self.selected.is_empty() {
                            format!("{} items | 0 selected", self.rows.len())
                        } else {
                            format!(
                                "{} items | {} selected ({})",
                                self.rows.len(),
                                self.selected.len(),
                                format_bytes(sel_bytes)
                            )
                        };
                        ui.label(RichText::new(sel_info).color(pal.text_muted));
                    });
                });
            }
            ui.add_space(4.0);
        });

        // Left Quick-Access Sidebar
        egui::Panel::left("sidebar")
            .default_size(185.0)
            .resizable(true)
            .show(ui, |ui| {
                ui.add_space(6.0);
                ui.label(RichText::new("Locations").strong().color(pal.text_muted));
                for fav in self.favorites.clone() {
                    let label = fav
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("Folder");
                    if ui.selectable_label(false, format!("  {label}")).clicked() {
                        self.navigate_local(fav);
                    }
                }
                ui.separator();
                ui.label(RichText::new("Drives").strong().color(pal.text_muted));
                for drv in self.drives.clone() {
                    let label = drv.display().to_string();
                    if ui.selectable_label(false, format!("  {label}")).clicked() {
                        self.navigate_local(drv);
                    }
                }

                if let BrowserMode::Archive { info, .. } = &self.mode {
                    ui.separator();
                    ui.label(RichText::new("Active Archive").strong().color(pal.accent));
                    ui.label(format!("Format: {}", info.format.display_name()));
                    ui.label(format!("Files: {}", info.file_count));
                    ui.label(format!("Size: {}", format_bytes(info.unpacked_total)));
                    ui.label(format!("Ratio: {:.1}%", info.compression_ratio()));
                }

                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(format!(
                            "RAM: {} MiB\nCPUs: {} (using {})",
                            self.gov.total_ram_mb, self.gov.logical_cpus, self.settings.max_threads
                        ))
                        .small()
                        .color(pal.text_muted),
                    );
                });
            });

        // Central Virtualized File / Archive Table
        egui::CentralPanel::default().show(ui, |ui| {
            let mut open_local_dir: Option<PathBuf> = None;
            let mut open_archive_file: Option<PathBuf> = None;
            let mut enter_inner_dir: Option<String> = None;
            let mut preview_entry: Option<(String, u64)> = None;
            let mut quick_extract: Option<(PathBuf, PathBuf)> = None;
            let mut sort_change: Option<SortCol> = None;
            let mut ctx_pack = false;
            let mut ctx_extract = false;
            let mut ctx_test = false;
            let mut ctx_select_all = false;
            let mut ctx_clear_sel = false;

            let available = ui.available_size();
            let table = TableBuilder::new(ui)
                .striped(true)
                .resizable(true)
                .auto_shrink([false, false])
                .sense(egui::Sense::click())
                .min_scrolled_height(available.y)
                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                .column(Column::remainder().at_least(220.0))
                .column(Column::initial(95.0).at_least(70.0))
                .column(Column::initial(95.0).at_least(70.0))
                .column(Column::initial(65.0).at_least(50.0))
                .column(Column::initial(110.0).at_least(70.0))
                .column(Column::initial(140.0).at_least(100.0));

            if (available.x - self.last_table_width).abs() > 4.0 {
                self.last_table_width = available.x;
                table.reset();
            }

            table
                .header(24.0, |mut header| {
                    for (col, title) in [
                        (SortCol::Name, "Name"),
                        (SortCol::Size, "Size"),
                        (SortCol::Packed, "Packed"),
                        (SortCol::Ratio, "Ratio"),
                        (SortCol::Method, "Type / Method"),
                        (SortCol::Modified, "Modified"),
                    ] {
                        header.col(|ui| {
                            let arrow = if self.sort_col == col {
                                if self.sort_asc { " ▲" } else { " ▼" }
                            } else {
                                ""
                            };
                            if ui
                                .selectable_label(self.sort_col == col, format!("{title}{arrow}"))
                                .clicked()
                            {
                                sort_change = Some(col);
                            }
                        });
                    }
                })
                .body(|body| {
                    body.rows(22.0, self.rows.len(), |mut row| {
                        let row_idx = row.index();
                        let r = &self.rows[row_idx];
                        let is_sel = self.selected.contains(&r.key);
                        row.set_selected(is_sel);

                        let primary_col = if is_sel { pal.text_selected } else { pal.text_primary };
                        let muted_col = if is_sel { pal.text_selected } else { pal.text_muted };

                        row.col(|ui| {
                            let (badge_txt, badge_col) = if r.is_dir {
                                ("[DIR]", if is_sel { pal.text_selected } else { pal.warning })
                            } else if r.is_archive_file {
                                ("[ARC]", if is_sel { pal.text_selected } else { pal.accent })
                            } else {
                                ("[FILE]", muted_col)
                            };
                            ui.add(
                                egui::Label::new(
                                    RichText::new(badge_txt).small().monospace().color(badge_col),
                                )
                                .selectable(false),
                            );
                            let lock = if r.encrypted { "* " } else { "" };
                            let name_rt = RichText::new(format!("{lock}{}", r.name)).color(primary_col);
                            ui.add(
                                egui::Label::new(if is_sel { name_rt.strong() } else { name_rt })
                                    .selectable(false),
                            );
                        });

                        row.col(|ui| {
                            let txt = if r.is_dir {
                                "<DIR>".to_string()
                            } else {
                                format_bytes(r.size)
                            };
                            ui.add(
                                egui::Label::new(RichText::new(txt).monospace().color(primary_col))
                                    .selectable(false),
                            );
                        });

                        row.col(|ui| {
                            let txt = r
                                .packed
                                .map(format_bytes)
                                .unwrap_or_else(|| "-".to_string());
                            ui.add(
                                egui::Label::new(RichText::new(txt).monospace().color(muted_col))
                                    .selectable(false),
                            );
                        });

                        row.col(|ui| {
                            let txt = if !r.is_dir && r.size > 0 && r.packed.is_some() {
                                format!("{:.0}%", ratio_val(r))
                            } else {
                                "-".to_string()
                            };
                            ui.add(
                                egui::Label::new(RichText::new(txt).monospace().color(muted_col))
                                    .selectable(false),
                            );
                        });

                        row.col(|ui| {
                            ui.add(
                                egui::Label::new(RichText::new(&r.method).color(muted_col))
                                    .selectable(false),
                            );
                        });

                        row.col(|ui| {
                            let txt = r
                                .modified_unix
                                .map(format_unix_ts)
                                .unwrap_or_else(|| "-".to_string());
                            ui.add(
                                egui::Label::new(RichText::new(txt).monospace().color(muted_col))
                                    .selectable(false),
                            );
                        });

                        let row_resp = row.response().on_hover_cursor(egui::CursorIcon::Default);
                        let clicked = row_resp.clicked();
                        let double_clicked = row_resp.double_clicked();
                        let right_clicked = row_resp.secondary_clicked();

                        if (clicked || right_clicked) && !(right_clicked && is_sel) {
                            let (ctrl, shift) = ctx.input(|i| (i.modifiers.ctrl, i.modifiers.shift));
                            if shift && let Some(anchor) = self.selection_anchor {
                                let lo = anchor.min(row_idx);
                                let hi = anchor.max(row_idx);
                                if !ctrl {
                                    self.selected.clear();
                                }
                                for item in &self.rows[lo..=hi] {
                                    self.selected.insert(item.key.clone());
                                }
                            } else if ctrl {
                                if is_sel {
                                    self.selected.remove(&r.key);
                                } else {
                                    self.selected.insert(r.key.clone());
                                }
                                self.selection_anchor = Some(row_idx);
                            } else {
                                self.selected.clear();
                                self.selected.insert(r.key.clone());
                                self.selection_anchor = Some(row_idx);
                            }
                        }

                        if double_clicked {
                            match &self.mode {
                                BrowserMode::Local(_) => {
                                    let p = PathBuf::from(&r.key);
                                    if r.is_dir {
                                        open_local_dir = Some(p);
                                    } else if r.is_archive_file {
                                        open_archive_file = Some(p);
                                    }
                                }
                                BrowserMode::Archive { .. } => {
                                    if r.is_dir {
                                        enter_inner_dir = Some(r.key.clone());
                                    } else {
                                        preview_entry = Some((r.key.clone(), r.size));
                                    }
                                }
                            }
                        }

                        row_resp.context_menu(|ui| {
                            if matches!(self.mode, BrowserMode::Local(_)) {
                                if ui.button("Pack Selected...").clicked() {
                                    ctx_pack = true;
                                    ui.close();
                                }
                                let is_exe_or_bin = matches!(
                                    Path::new(&r.key)
                                        .extension()
                                        .and_then(|e| e.to_str())
                                        .map(|e| e.to_ascii_lowercase())
                                        .as_deref(),
                                    Some("exe") | Some("bin")
                                );
                                if r.is_archive_file || is_exe_or_bin {
                                    let open_lbl = if r.is_archive_file {
                                        "Open Archive"
                                    } else {
                                        "Open as Archive / SFX"
                                    };
                                    if ui.button(open_lbl).clicked() {
                                        open_archive_file = Some(PathBuf::from(&r.key));
                                        ui.close();
                                    }
                                }
                                if r.is_archive_file {
                                    let arc_path = PathBuf::from(&r.key);
                                    let cur_dir = arc_path
                                        .parent()
                                        .unwrap_or_else(|| Path::new("."))
                                        .to_path_buf();
                                    let stem = strip_archive_ext(&r.name);
                                    if ui.button("Extract Here").clicked() {
                                        quick_extract = Some((arc_path.clone(), cur_dir.clone()));
                                        ui.close();
                                    }
                                    if ui.button(format!("Extract to \"{stem}\\\"")).clicked() {
                                        quick_extract = Some((arc_path, cur_dir.join(stem)));
                                        ui.close();
                                    }
                                    if ui.button("Extract Options...").clicked() {
                                        ctx_extract = true;
                                        ui.close();
                                    }
                                    if ui.button("Test Archive").clicked() {
                                        ctx_test = true;
                                        ui.close();
                                    }
                                }
                            } else {
                                if !r.is_dir && ui.button("Preview File").clicked() {
                                    preview_entry = Some((r.key.clone(), r.size));
                                    ui.close();
                                }
                                if ui.button("Extract Selected...").clicked() {
                                    ctx_extract = true;
                                    ui.close();
                                }
                                if ui.button("Test Archive").clicked() {
                                    ctx_test = true;
                                    ui.close();
                                }
                            }
                            ui.separator();
                            if ui.button("Select All (Ctrl+A)").clicked() {
                                ctx_select_all = true;
                                ui.close();
                            }
                            if ui.button("Clear Selection (Esc)").clicked() {
                                ctx_clear_sel = true;
                                ui.close();
                            }
                        });
                    });
                });

            if ctx_pack {
                self.open_create_modal_from_selection();
            } else if ctx_extract {
                self.open_extract_modal();
            } else if ctx_test {
                self.start_test_job(ctx);
            } else if ctx_select_all {
                self.selected = self.rows.iter().map(|r| r.key.clone()).collect();
            } else if ctx_clear_sel {
                self.selected.clear();
                self.selection_anchor = None;
            }

            if let Some(col) = sort_change {
                if self.sort_col == col {
                    self.sort_asc = !self.sort_asc;
                } else {
                    self.sort_col = col;
                    self.sort_asc = true;
                }
                self.refresh_rows();
            }
            if let Some(dir) = open_local_dir {
                self.navigate_local(dir);
            } else if let Some(arc) = open_archive_file {
                self.open_archive_async(arc, None, ctx);
            } else if let Some((arc, dest)) = quick_extract {
                self.start_quick_extract(arc, dest, ctx);
            } else if let Some((entry_path, sz)) = preview_entry {
                self.start_preview_job(entry_path, sz, ctx);
            } else if let Some(inner) = enter_inner_dir {
                if let BrowserMode::Archive { inner_dir, .. } = &mut self.mode {
                    *inner_dir = inner;
                }
                self.selected.clear();
                self.refresh_rows();
            }
        });

        // Modals
        match render_create_modal(ctx, &mut self.create_modal, self.gov.logical_cpus) {
            ModalAction::StartCreate => self.start_create_job(ctx),
            _ => {}
        }
        match render_extract_modal(ctx, &mut self.extract_modal) {
            ModalAction::StartExtract => self.start_extract_job(ctx),
            _ => {}
        }
        match render_find_modal(ctx, &mut self.find_modal, self.theme) {
            ModalAction::StartSearch => self.start_search_job(ctx),
            _ => {}
        }
        match render_convert_modal(ctx, &mut self.convert_modal) {
            ModalAction::StartConvert => self.start_convert_job(ctx),
            _ => {}
        }
        match render_password_modal(ctx, &mut self.password_modal) {
            ModalAction::RetryOpenWithPassword => {
                let path = self.password_modal.archive_path.clone();
                let pw = Some(self.password_modal.password.clone());
                self.password_modal.open = false;
                self.open_archive_async(path, pw, ctx);
            }
            _ => {}
        }
        if matches!(
            render_benchmark_modal(
                ctx,
                &mut self.bench_open,
                self.bench_report.as_ref(),
                self.busy,
                self.theme
            ),
            ModalAction::RunBenchmark
        ) {
            self.start_benchmark_job(ctx);
        }

        let info_ref = match &self.mode {
            BrowserMode::Archive { info, .. } => Some(info),
            _ => None,
        };
        render_info_modal(ctx, &mut self.info_open, info_ref, self.theme);
        render_test_report_modal(ctx, &mut self.test_open, self.test_report.as_ref(), self.theme);
        render_preview_modal(ctx, &mut self.preview_modal, self.theme);
        match render_about_modal(
            ctx,
            &mut self.about_open,
            self.logo_tex.as_ref(),
            crabpack_core::version(),
            self.gov.total_ram_mb,
            self.gov.logical_cpus,
            self.settings.max_threads,
            self.settings.eco_mode,
            self.theme,
        ) {
            AboutAction::OpenAgreement => {
                self.agreement_open = true;
            }
            AboutAction::OpenInstall => {
                self.install_modal.open = true;
            }
            AboutAction::None => {}
        }

        match render_agreement_modal(ctx, &mut self.agreement_open, self.accepted_agreement, self.theme) {
            AgreementAction::Accepted => {
                self.accepted_agreement = true;
                self.install_modal.agreed_terms = true;
                save_persisted_settings(&self.settings, true);
            }
            AgreementAction::Declined => {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            AgreementAction::None => {}
        }

        match render_install_modal(ctx, &mut self.install_modal, self.logo_tex.as_ref(), self.theme) {
            InstallModalAction::RunInstall => self.run_install_from_modal(),
            InstallModalAction::RunUninstall => {
                let _ = uninstall_windows_integration(InstallScope::CurrentUser);
                let _ = uninstall_windows_integration(InstallScope::SystemWide);
                self.install_modal.status = Some((
                    true,
                    "Removed CrabPack Windows context menu, file associations & PATH entries.".into(),
                ));
                self.status_message = "Removed Windows shell integration.".into();
                self.status_is_error = false;
            }
            InstallModalAction::None => {}
        }

        if render_settings_modal(ctx, &mut self.settings, self.gov.logical_cpus) {
            self.theme = self.settings.theme;
            self.gov = ResourceGovernor::detect(self.settings.eco_mode, Some(self.settings.max_threads));
            apply_theme(ctx, self.theme, self.settings.eco_mode);
            save_persisted_settings(&self.settings, self.accepted_agreement);
        }

        if self.splash_active {
            render_splash_overlay(
                ctx,
                self.logo_tex.as_ref(),
                self.splash_started.elapsed().as_secs_f32() / self.splash_duration.as_secs_f32().max(0.01),
                self.theme,
            );
        }
    }
}

fn load_png_texture(ctx: &egui::Context, name: &str, bytes: &[u8]) -> Option<egui::TextureHandle> {
    let icon = eframe::icon_data::from_png_bytes(bytes).ok()?;
    let color_img = egui::ColorImage::from_rgba_unmultiplied(
        [icon.width as usize, icon.height as usize],
        &icon.rgba,
    );
    Some(ctx.load_texture(name, color_img, egui::TextureOptions::LINEAR))
}

fn render_splash_overlay(
    ctx: &egui::Context,
    logo: Option<&egui::TextureHandle>,
    progress: f32,
    theme: ThemeKind,
) {
    let pal = palette(theme);
    let screen = ctx.content_rect();
    ctx.layer_painter(egui::LayerId::new(
        egui::Order::Foreground,
        egui::Id::unique("crabpack_splash_backdrop"),
    ))
    .rect_filled(
        screen,
        0.0,
        egui::Color32::from_rgba_unmultiplied(10, 12, 18, 215),
    );
    egui::Area::new(egui::Id::unique("crabpack_splash_overlay"))
        .order(egui::Order::Foreground)
        .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
        .show(ctx, |ui| {
            egui::Frame::new()
                .fill(pal.bg_elevated)
                .stroke(egui::Stroke::new(1.5, pal.accent))
                .corner_radius(egui::CornerRadius::same(16))
                .inner_margin(egui::Margin::symmetric(34, 26))
                .show(ui, |ui| {
                    ui.vertical_centered(|ui| {
                        if let Some(tex) = logo {
                            egui::Frame::new()
                                .fill(egui::Color32::from_rgb(245, 246, 249))
                                .corner_radius(egui::CornerRadius::same(14))
                                .inner_margin(egui::Margin::same(8))
                                .show(ui, |ui| {
                                    ui.add(
                                        egui::Image::new(tex)
                                            .fit_to_exact_size(egui::vec2(210.0, 210.0))
                                            .corner_radius(egui::CornerRadius::same(10)),
                                    );
                                });
                            ui.add_space(14.0);
                        }
                        ui.label(
                            RichText::new(format!("CrabPack v{}", crabpack_core::version()))
                                .size(24.0)
                                .strong()
                                .color(pal.accent),
                        );
                        ui.label(
                            RichText::new("High-Performance Pure-Rust File Archiver")
                                .size(13.0)
                                .color(pal.text_primary),
                        );
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new("Developed by BhumiDesk Expert")
                                .strong()
                                .color(pal.success),
                        );
                        ui.add_space(12.0);
                        ui.add(
                            egui::ProgressBar::new(progress.clamp(0.0, 1.0))
                                .desired_width(240.0)
                                .show_percentage(),
                        );
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new("Click anywhere to continue")
                                .small()
                                .color(pal.text_muted),
                        );
                    });
                });
        });
}

fn settings_file_path() -> Option<PathBuf> {
    if let Ok(appdata) = std::env::var("APPDATA") {
        return Some(PathBuf::from(appdata).join("Crabpack").join("settings.json"));
    }
    std::env::var("HOME")
        .ok()
        .map(|h| PathBuf::from(h).join(".config").join("crabpack").join("settings.json"))
}

fn load_persisted_settings() -> Option<PersistedSettings> {
    let path = settings_file_path()?;
    let txt = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&txt).ok()
}

fn save_persisted_settings(st: &SettingsModalState, accepted_agreement: bool) {
    let Some(path) = settings_file_path() else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let persisted = PersistedSettings {
        theme: st.theme,
        eco_mode: st.eco_mode,
        default_format: st.default_format,
        default_level: st.default_level,
        max_threads: st.max_threads,
        accepted_agreement,
    };
    if let Ok(json) = serde_json::to_string_pretty(&persisted) {
        let _ = std::fs::write(path, json);
    }
}

fn format_hex_dump(data: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(data.len() * 4);
    for (row, chunk) in data.chunks(16).enumerate() {
        let _ = write!(out, "{:08x}  ", row * 16);
        for i in 0..16 {
            if let Some(b) = chunk.get(i) {
                let _ = write!(out, "{b:02x} ");
            } else {
                out.push_str("   ");
            }
            if i == 7 {
                out.push(' ');
            }
        }
        out.push_str(" |");
        for &b in chunk {
            let ch = if b.is_ascii_graphic() || b == b' ' {
                b as char
            } else {
                '.'
            };
            out.push(ch);
        }
        out.push_str("|\n");
    }
    out
}

fn ratio_val(r: &DisplayRow) -> f64 {
    if r.size == 0 {
        return 100.0;
    }
    match r.packed {
        Some(p) => (p as f64 / r.size as f64) * 100.0,
        None => 100.0,
    }
}

fn format_duration(secs: f64) -> String {
    let total = secs.max(0.0).round() as u64;
    let h = total / 3600;
    let m = (total % 3600) / 60;
    let s = total % 60;
    if h > 0 {
        format!("{h:02}:{m:02}:{s:02}")
    } else {
        format!("{m:02}:{s:02}")
    }
}

fn format_unix_ts(secs: i64) -> String {
    DateTime::<Utc>::from_timestamp(secs, 0)
        .map(|dt| dt.with_timezone(&Local).format("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_else(|| "-".into())
}

fn detect_windows_drives() -> Vec<PathBuf> {
    let mut out = Vec::new();
    for letter in b'A'..=b'Z' {
        let p = PathBuf::from(format!("{}:\\", letter as char));
        if p.exists() {
            out.push(p);
        }
    }
    if out.is_empty() {
        out.push(PathBuf::from("/"));
    }
    out
}

fn main() -> eframe::Result {
    let startup = parse_startup_action();
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([1080.0, 680.0])
        .with_min_inner_size([720.0, 460.0])
        .with_drag_and_drop(true);
    if let Ok(icon) = eframe::icon_data::from_png_bytes(LOGO_ICON_PNG) {
        viewport = viewport.with_icon(Arc::new(icon));
    }
    let options = eframe::NativeOptions {
        viewport,
        multisampling: 0,
        ..Default::default()
    };
    eframe::run_native(
        "CrabPack — BhumiDesk Expert",
        options,
        Box::new(move |cc| Ok(Box::new(CrabpackApp::new(cc, startup)))),
    )
}
