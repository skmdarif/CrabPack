#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use crabpack_core::legal::{
    DEVELOPER_NAME, LICENSE_AGREEMENT, USER_AGREEMENT, YOUTUBE_URL, ZERO_TELEMETRY_SUMMARY,
};
use crabpack_core::windows_shell::{
    InstallScope, ShellInstallConfig, default_install_dir, install_windows_integration,
    is_process_elevated, relaunch_elevated, uninstall_windows_integration,
};
use eframe::egui;
use egui::{Color32, RichText};
use flate2::read::GzDecoder;
use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;

const LOGO_SPLASH_PNG: &[u8] = include_bytes!("../../crabpack-ui/assets/logo_splash.png");
const LOGO_ICON_PNG: &[u8] = include_bytes!("../../crabpack-ui/assets/logo_icon.png");
const LOGO_ICO_BYTES: &[u8] = include_bytes!("../../crabpack-ui/assets/crabpack.ico");

#[cfg(has_embedded_bins)]
const UI_EXE_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/crabpack-ui.exe.gz"));
#[cfg(has_embedded_bins)]
const CLI_EXE_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/crabpack.exe.gz"));

fn gunzip(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut dec = GzDecoder::new(data);
    let mut out = Vec::new();
    dec.read_to_end(&mut out).map_err(|e| e.to_string())?;
    Ok(out)
}

struct SetupApp {
    logo: Option<egui::TextureHandle>,
    scope: InstallScope,
    install_dir: String,
    context_menu: bool,
    file_associations: bool,
    add_to_path: bool,
    start_menu_shortcut: bool,
    desktop_shortcut: bool,
    agreed_terms: bool,
    show_terms: bool,
    installed_ui_path: Option<PathBuf>,
    status: Option<(bool, String)>,
}

impl SetupApp {
    fn new(cc: &eframe::CreationContext<'_>, auto_arg: Option<String>) -> Self {
        let mut visuals = egui::Visuals::dark();
        visuals.panel_fill = Color32::from_rgb(18, 21, 28);
        visuals.window_fill = Color32::from_rgb(24, 28, 37);
        cc.egui_ctx.set_visuals(visuals);

        let logo = eframe::icon_data::from_png_bytes(LOGO_SPLASH_PNG)
            .ok()
            .map(|ic| {
                let img = egui::ColorImage::from_rgba_unmultiplied(
                    [ic.width as usize, ic.height as usize],
                    &ic.rgba,
                );
                cc.egui_ctx
                    .load_texture("setup_logo", img, egui::TextureOptions::LINEAR)
            });

        let scope = if is_process_elevated() {
            InstallScope::SystemWide
        } else {
            InstallScope::CurrentUser
        };

        let mut app = Self {
            logo,
            scope,
            install_dir: default_install_dir(scope).display().to_string(),
            context_menu: true,
            file_associations: true,
            add_to_path: true,
            start_menu_shortcut: true,
            desktop_shortcut: true,
            agreed_terms: false,
            show_terms: true,
            installed_ui_path: None,
            status: None,
        };

        if let Some(arg) = auto_arg {
            match arg.as_str() {
                "--install-system" => {
                    app.scope = InstallScope::SystemWide;
                    app.install_dir = default_install_dir(InstallScope::SystemWide)
                        .display()
                        .to_string();
                    app.agreed_terms = true;
                    app.run_install();
                }
                "--install-user" => {
                    app.scope = InstallScope::CurrentUser;
                    app.install_dir = default_install_dir(InstallScope::CurrentUser)
                        .display()
                        .to_string();
                    app.agreed_terms = true;
                    app.run_install();
                }
                "--uninstall" => {
                    let _ = uninstall_windows_integration(InstallScope::CurrentUser);
                    let _ = uninstall_windows_integration(InstallScope::SystemWide);
                    app.status = Some((
                        true,
                        "Uninstalled CrabPack Windows shell integration and shortcuts.".into(),
                    ));
                }
                _ => {}
            }
        }
        app
    }

    fn run_install(&mut self) {
        if self.scope == InstallScope::SystemWide && !is_process_elevated() {
            if let Ok(cur_exe) = std::env::current_exe() {
                match relaunch_elevated(&cur_exe, "--install-system") {
                    Ok(()) => {
                        self.status = Some((
                            true,
                            "Opened Administrator (UAC) installer window for System-Wide setup.".into(),
                        ));
                    }
                    Err(e) => self.status = Some((false, e.to_string())),
                }
            }
            return;
        }

        let cfg = ShellInstallConfig {
            scope: self.scope,
            install_dir: PathBuf::from(self.install_dir.trim()),
            context_menu: self.context_menu,
            file_associations: self.file_associations,
            add_to_path: self.add_to_path,
            start_menu_shortcut: self.start_menu_shortcut,
            desktop_shortcut: self.desktop_shortcut,
        };

        let res = (|| -> Result<crabpack_core::windows_shell::InstallReport, String> {
            #[cfg(has_embedded_bins)]
            {
                let ui_bytes = gunzip(UI_EXE_GZ)?;
                let cli_bytes = gunzip(CLI_EXE_GZ)?;
                return install_windows_integration(
                    &cfg,
                    Err(&ui_bytes),
                    Some(Err(&cli_bytes)),
                    LOGO_ICO_BYTES,
                )
                .map_err(|e| e.to_string());
            }
            #[cfg(not(has_embedded_bins))]
            {
                let exe = std::env::current_exe().map_err(|e| e.to_string())?;
                let dir = exe.parent().ok_or("missing parent dir")?;
                let ui_src = dir.join("crabpack-ui.exe");
                let cli_src = dir.join("crabpack.exe");
                if !ui_src.is_file() {
                    return Err(format!("could not find '{}'", ui_src.display()));
                }
                let cli_opt = cli_src.is_file().then_some(Ok(cli_src.as_path()));
                install_windows_integration(&cfg, Ok(&ui_src), cli_opt, LOGO_ICO_BYTES)
                    .map_err(|e| e.to_string())
            }
        })();

        match res {
            Ok(rep) => {
                self.installed_ui_path = Some(rep.install_dir.join("crabpack-ui.exe"));
                self.status = Some((
                    true,
                    format!(
                        "Installed to {} | Right-Click Context Menu: {} | {} extensions associated",
                        rep.install_dir.display(),
                        if rep.context_menu_registered { "Ready" } else { "Off" },
                        rep.associations_registered
                    ),
                ));
            }
            Err(e) => {
                self.status = Some((false, format!("Install failed: {e}")));
            }
        }
    }
}

impl eframe::App for SetupApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let accent = Color32::from_rgb(249, 115, 22);
        let ok_col = Color32::from_rgb(52, 211, 153);
        let err_col = Color32::from_rgb(248, 113, 113);
        let muted = Color32::from_rgb(148, 163, 184);

        egui::CentralPanel::default().show(ui, |ui| {
            ui.horizontal(|ui| {
                if let Some(tex) = &self.logo {
                    egui::Frame::new()
                        .fill(Color32::from_rgb(245, 246, 249))
                        .corner_radius(egui::CornerRadius::same(12))
                        .inner_margin(egui::Margin::same(6))
                        .show(ui, |ui| {
                            ui.add(
                                egui::Image::new(tex)
                                    .fit_to_exact_size(egui::vec2(88.0, 88.0))
                                    .corner_radius(egui::CornerRadius::same(8)),
                            );
                        });
                }
                ui.add_space(10.0);
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new(format!("CrabPack Setup v{}", crabpack_core::version()))
                            .size(22.0)
                            .strong()
                            .color(accent),
                    );
                    ui.label(RichText::new(format!("Developed by {DEVELOPER_NAME}")).strong());
                    ui.label(
                        RichText::new("Zero Telemetry • No Data Collection • 100% Pure-Rust Archiver")
                            .small()
                            .color(ok_col),
                    );
                    ui.hyperlink_to("YouTube: @ebhumi (BhumiDesk Expert)", YOUTUBE_URL);
                });
            });

            ui.add_space(8.0);
            ui.separator();

            ui.horizontal(|ui| {
                ui.label(RichText::new("Install Scope:").strong());
                if ui
                    .radio(self.scope == InstallScope::CurrentUser, "Current User (No UAC)")
                    .clicked()
                {
                    self.scope = InstallScope::CurrentUser;
                    self.install_dir = default_install_dir(InstallScope::CurrentUser)
                        .display()
                        .to_string();
                }
                let sys_lbl = if is_process_elevated() {
                    "System-Wide (All Users)"
                } else {
                    "System-Wide (All Users, UAC)"
                };
                if ui.radio(self.scope == InstallScope::SystemWide, sys_lbl).clicked() {
                    self.scope = InstallScope::SystemWide;
                    self.install_dir = default_install_dir(InstallScope::SystemWide)
                        .display()
                        .to_string();
                }
            });

            ui.horizontal(|ui| {
                ui.label("Destination:");
                ui.add(egui::TextEdit::singleline(&mut self.install_dir).desired_width(420.0));
            });

            ui.add_space(4.0);
            ui.checkbox(
                &mut self.context_menu,
                "Windows Explorer Right-Click Context Menu (Add to .7z/.zip, Extract Here, Extract to folder, Test)",
            );
            ui.checkbox(
                &mut self.file_associations,
                "Associate WinRAR-compatible archives (.rar, .7z, .cpk, .cab, .tar, .gz, .xz, .zst, .lz4, .lha)",
            );
            ui.horizontal(|ui| {
                ui.checkbox(&mut self.add_to_path, "Add crabpack.exe to PATH");
                ui.checkbox(&mut self.start_menu_shortcut, "Start Menu shortcut");
                ui.checkbox(&mut self.desktop_shortcut, "Desktop shortcut");
            });

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.checkbox(
                    &mut self.agreed_terms,
                    "I accept the License Agreement (MIT/Apache-2.0), User Agreement & Zero-Telemetry Policy",
                );
                if ui.small_button(if self.show_terms { "Hide Terms" } else { "Read Terms" }).clicked() {
                    self.show_terms = !self.show_terms;
                }
            });

            if self.show_terms {
                let legal_text = format!(
                    "{ZERO_TELEMETRY_SUMMARY}\n\n---\n{USER_AGREEMENT}\n\n---\n{LICENSE_AGREEMENT}"
                );
                egui::ScrollArea::vertical()
                    .max_height(155.0)
                    .show(ui, |ui| {
                        ui.add(
                            egui::TextEdit::multiline(&mut legal_text.as_str())
                                .font(egui::TextStyle::Monospace)
                                .desired_width(f32::INFINITY),
                        );
                    });
            }

            if let Some((ok, msg)) = &self.status {
                ui.add_space(6.0);
                ui.label(RichText::new(msg).color(if *ok { ok_col } else { err_col }).strong());
            }

            ui.add_space(8.0);
            ui.separator();
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        self.agreed_terms,
                        egui::Button::new(RichText::new("One-Click Install").strong()),
                    )
                    .clicked()
                {
                    self.run_install();
                }
                if let Some(ui_exe) = &self.installed_ui_path
                    && ui.button(RichText::new("Launch CrabPack").color(ok_col).strong()).clicked()
                {
                    let _ = std::process::Command::new(ui_exe).spawn();
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                }
                if ui.button("Uninstall").clicked() {
                    let _ = uninstall_windows_integration(InstallScope::CurrentUser);
                    let _ = uninstall_windows_integration(InstallScope::SystemWide);
                    self.status = Some((true, "Removed Windows shell integration.".into()));
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(RichText::new("Offline • Safe • Zero Telemetry").small().color(muted));
                });
            });
        });
    }
}

fn main() -> eframe::Result {
    let arg = std::env::args().nth(1);
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([660.0, 560.0])
        .with_resizable(false);
    if let Ok(icon) = eframe::icon_data::from_png_bytes(LOGO_ICON_PNG) {
        viewport = viewport.with_icon(Arc::new(icon));
    }
    let options = eframe::NativeOptions {
        viewport,
        multisampling: 0,
        ..Default::default()
    };
    eframe::run_native(
        "CrabPack Installer — BhumiDesk Expert",
        options,
        Box::new(move |cc| Ok(Box::new(SetupApp::new(cc, arg)))),
    )
}
