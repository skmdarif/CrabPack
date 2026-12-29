use crate::error::{CrabError, CrabResult};
use crate::legal::{APP_NAME, DEVELOPER_NAME, LICENSE_AGREEMENT, USER_AGREEMENT, YOUTUBE_URL, ZERO_TELEMETRY_SUMMARY};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallScope {
    CurrentUser,
    SystemWide,
}

#[derive(Debug, Clone)]
pub struct ShellInstallConfig {
    pub scope: InstallScope,
    pub install_dir: PathBuf,
    pub context_menu: bool,
    pub file_associations: bool,
    pub add_to_path: bool,
    pub start_menu_shortcut: bool,
    pub desktop_shortcut: bool,
}

impl Default for ShellInstallConfig {
    fn default() -> Self {
        let scope = if is_process_elevated() {
            InstallScope::SystemWide
        } else {
            InstallScope::CurrentUser
        };
        Self {
            scope,
            install_dir: default_install_dir(scope),
            context_menu: true,
            file_associations: true,
            add_to_path: true,
            start_menu_shortcut: true,
            desktop_shortcut: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct InstallReport {
    pub scope: InstallScope,
    pub install_dir: PathBuf,
    pub context_menu_registered: bool,
    pub associations_registered: usize,
    pub path_updated: bool,
}

pub fn default_install_dir(scope: InstallScope) -> PathBuf {
    match scope {
        InstallScope::SystemWide => PathBuf::from(r"C:\Program Files\CrabPack"),
        InstallScope::CurrentUser => {
            if let Ok(local) = std::env::var("LOCALAPPDATA") {
                PathBuf::from(local).join("Programs").join("CrabPack")
            } else if let Ok(home) = std::env::var("USERPROFILE") {
                PathBuf::from(home).join("AppData").join("Local").join("Programs").join("CrabPack")
            } else {
                PathBuf::from(r"C:\CrabPack")
            }
        }
    }
}

pub const ARCHIVE_SHELL_EXTS: &[&str] = &[
    "rar", "7z", "zip", "zipx", "cpk", "cab", "iso", "img", "lha", "lzh", "tar", "gz", "tgz",
    "bz2", "tbz2", "tbz", "xz", "txz", "zst", "tzst", "lz4", "tlz4", "lzma", "tlz", "deb", "ar",
    "cbr", "cbz", "cb7", "cbt",
];

pub const FILE_ASSOC_EXTS: &[&str] = &[
    "rar", "7z", "cpk", "cab", "lha", "lzh", "tar", "gz", "tgz", "bz2", "tbz2", "xz", "txz",
    "zst", "tzst", "lz4", "tlz4", "lzma", "cbr", "cb7", "cbt",
];

#[cfg(windows)]
mod win {
    use super::*;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};

    type HKEY = isize;
    type HANDLE = isize;
    type HWND = isize;

    const HKEY_CURRENT_USER: HKEY = -0x7fff_ffff_isize; // 0x80000001
    const HKEY_LOCAL_MACHINE: HKEY = -0x7fff_fffe_isize; // 0x80000002
    const KEY_READ: u32 = 0x20019;
    const KEY_WRITE: u32 = 0x20006;
    const REG_OPTION_NON_VOLATILE: u32 = 0;
    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ELEVATION: u32 = 20;
    const SHCNE_ASSOCCHANGED: u32 = 0x0800_0000;
    const SHCNF_IDLIST: u32 = 0x0000;
    const HWND_BROADCAST: HWND = 0xffff;
    const WM_SETTINGCHANGE: u32 = 0x001A;
    const SMTO_ABORTIFHUNG: u32 = 0x0002;
    const SW_SHOWNORMAL: i32 = 1;

    #[repr(C)]
    struct TokenElevation {
        token_is_elevated: u32,
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegCreateKeyExW(
            hkey: HKEY,
            subkey: *const u16,
            reserved: u32,
            class: *const u16,
            options: u32,
            sam: u32,
            security: *const u8,
            result: *mut HKEY,
            disposition: *mut u32,
        ) -> i32;
        fn RegOpenKeyExW(
            hkey: HKEY,
            subkey: *const u16,
            options: u32,
            sam: u32,
            result: *mut HKEY,
        ) -> i32;
        fn RegSetValueExW(
            hkey: HKEY,
            value_name: *const u16,
            reserved: u32,
            val_type: u32,
            data: *const u8,
            cb_data: u32,
        ) -> i32;
        fn RegQueryValueExW(
            hkey: HKEY,
            value_name: *const u16,
            reserved: *mut u32,
            val_type: *mut u32,
            data: *mut u8,
            cb_data: *mut u32,
        ) -> i32;
        fn RegDeleteTreeW(hkey: HKEY, subkey: *const u16) -> i32;
        fn RegCloseKey(hkey: HKEY) -> i32;
        fn OpenProcessToken(process: HANDLE, access: u32, token: *mut HANDLE) -> i32;
        fn GetTokenInformation(
            token: HANDLE,
            class: u32,
            info: *mut u8,
            len: u32,
            ret_len: *mut u32,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> HANDLE;
        fn CloseHandle(h: HANDLE) -> i32;
    }

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn SHChangeNotify(event_id: u32, flags: u32, item1: *const u8, item2: *const u8);
        fn ShellExecuteW(
            hwnd: HWND,
            operation: *const u16,
            file: *const u16,
            params: *const u16,
            dir: *const u16,
            show_cmd: i32,
        ) -> isize;
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn SendMessageTimeoutW(
            hwnd: HWND,
            msg: u32,
            wparam: usize,
            lparam: *const u16,
            flags: u32,
            timeout_ms: u32,
            result: *mut usize,
        ) -> isize;
    }

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    fn root_hkey(scope: InstallScope) -> HKEY {
        match scope {
            InstallScope::CurrentUser => HKEY_CURRENT_USER,
            InstallScope::SystemWide => HKEY_LOCAL_MACHINE,
        }
    }

    fn reg_set_sz(root: HKEY, subkey: &str, name: Option<&str>, value: &str, expand: bool) -> CrabResult<()> {
        let sub_w = to_wide(subkey);
        let mut hk: HKEY = 0;
        let rc = unsafe {
            RegCreateKeyExW(
                root,
                sub_w.as_ptr(),
                0,
                null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                null(),
                &mut hk,
                null_mut(),
            )
        };
        if rc != 0 {
            return Err(CrabError::Format(format!(
                "Registry access denied creating '{subkey}' (code {rc}). Try Current User install or run as Administrator."
            )));
        }
        let name_w = name.map(to_wide);
        let name_ptr = name_w.as_ref().map_or(null(), |v| v.as_ptr());
        let val_w = to_wide(value);
        let ty = if expand { REG_EXPAND_SZ } else { REG_SZ };
        let rc2 = unsafe {
            RegSetValueExW(
                hk,
                name_ptr,
                0,
                ty,
                val_w.as_ptr() as *const u8,
                (val_w.len() * 2) as u32,
            )
        };
        unsafe { RegCloseKey(hk) };
        if rc2 != 0 {
            return Err(CrabError::Format(format!(
                "Registry write failed for '{subkey}' (code {rc2})"
            )));
        }
        Ok(())
    }

    fn reg_query_sz(root: HKEY, subkey: &str, name: &str) -> Option<String> {
        let sub_w = to_wide(subkey);
        let name_w = to_wide(name);
        let mut hk: HKEY = 0;
        if unsafe { RegOpenKeyExW(root, sub_w.as_ptr(), 0, KEY_READ, &mut hk) } != 0 {
            return None;
        }
        let mut cb: u32 = 0;
        let mut ty: u32 = 0;
        let rc = unsafe {
            RegQueryValueExW(hk, name_w.as_ptr(), null_mut(), &mut ty, null_mut(), &mut cb)
        };
        if rc != 0 || cb < 2 {
            unsafe { RegCloseKey(hk) };
            return None;
        }
        let mut buf = vec![0u16; (cb as usize + 1) / 2];
        let rc2 = unsafe {
            RegQueryValueExW(
                hk,
                name_w.as_ptr(),
                null_mut(),
                &mut ty,
                buf.as_mut_ptr() as *mut u8,
                &mut cb,
            )
        };
        unsafe { RegCloseKey(hk) };
        if rc2 != 0 {
            return None;
        }
        while buf.last() == Some(&0) {
            buf.pop();
        }
        Some(String::from_utf16_lossy(&buf))
    }

    fn reg_delete_tree(root: HKEY, subkey: &str) {
        let sub_w = to_wide(subkey);
        unsafe {
            RegDeleteTreeW(root, sub_w.as_ptr());
        }
    }

    fn add_menu_item(root: HKEY, base_key: &str, label: &str, icon: &str, cmd: &str) -> CrabResult<()> {
        reg_set_sz(root, base_key, Some("MUIVerb"), label, false)?;
        reg_set_sz(root, base_key, Some("Icon"), icon, false)?;
        let cmd_key = format!("{base_key}\\command");
        reg_set_sz(root, &cmd_key, None, cmd, false)
    }

    pub fn is_elevated() -> bool {
        unsafe {
            let mut token: HANDLE = 0;
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let mut elev = TokenElevation { token_is_elevated: 0 };
            let mut ret_len = 0u32;
            let ok = GetTokenInformation(
                token,
                TOKEN_ELEVATION,
                &mut elev as *mut _ as *mut u8,
                std::mem::size_of::<TokenElevation>() as u32,
                &mut ret_len,
            );
            CloseHandle(token);
            ok != 0 && elev.token_is_elevated != 0
        }
    }

    pub fn run_elevated(exe: &Path, args: &str) -> CrabResult<()> {
        let verb = to_wide("runas");
        let file = to_wide(&exe.display().to_string());
        let params = to_wide(args);
        let dir_w = exe.parent().map(|p| to_wide(&p.display().to_string()));
        let dir_ptr = dir_w.as_ref().map_or(null(), |v| v.as_ptr());
        let hinst = unsafe {
            ShellExecuteW(
                0,
                verb.as_ptr(),
                file.as_ptr(),
                params.as_ptr(),
                dir_ptr,
                SW_SHOWNORMAL,
            )
        };
        if hinst <= 32 {
            return Err(CrabError::Format(format!(
                "UAC elevation cancelled or failed (code {hinst})"
            )));
        }
        Ok(())
    }

    pub fn refresh_shell() {
        let env_w = to_wide("Environment");
        unsafe {
            SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, null(), null());
            let mut res = 0usize;
            SendMessageTimeoutW(
                HWND_BROADCAST,
                WM_SETTINGCHANGE,
                0,
                env_w.as_ptr(),
                SMTO_ABORTIFHUNG,
                1500,
                &mut res,
            );
        }
    }

    pub fn create_shortcut(lnk_path: &Path, target: &Path, icon: &Path, desc: &str) {
        if let Some(parent) = lnk_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let esc = |p: &Path| p.display().to_string().replace('\'', "''");
        let desc_esc = desc.replace('\'', "''");
        let script = format!(
            "$ws = New-Object -ComObject WScript.Shell; \
             $s = $ws.CreateShortcut('{}'); \
             $s.TargetPath = '{}'; \
             $s.IconLocation = '{}'; \
             $s.Description = '{}'; \
             $s.Save()",
            esc(lnk_path),
            esc(target),
            esc(icon),
            desc_esc
        );
        let mut cmd = std::process::Command::new("powershell.exe");
        cmd.args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", &script]);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        let _ = cmd.status();
    }

    pub fn register_shell_and_install(
        cfg: &ShellInstallConfig,
        ui_exe: &Path,
        ico_path: &Path,
    ) -> CrabResult<InstallReport> {
        let root = root_hkey(cfg.scope);
        let ui_str = ui_exe.display().to_string();
        let ico_str = ico_path.display().to_string();
        let cls_prefix = "Software\\Classes";

        // 1. Register ProgID for CrabPack archives
        let prog_id = format!("{cls_prefix}\\CrabPack.Archive");
        reg_set_sz(root, &prog_id, None, "CrabPack Archive", false)?;
        reg_set_sz(root, &format!("{prog_id}\\DefaultIcon"), None, &ico_str, false)?;
        reg_set_sz(
            root,
            &format!("{prog_id}\\shell\\open\\command"),
            None,
            &format!("\"{ui_str}\" \"%1\""),
            false,
        )?;

        // 2. Cascading Context Menu for All Files (*) and Directories
        if cfg.context_menu {
            for target in ["*", "Directory"] {
                let menu_root = format!("{cls_prefix}\\{target}\\shell\\CrabPack");
                reg_delete_tree(root, &menu_root);
                reg_set_sz(root, &menu_root, Some("MUIVerb"), "CrabPack", false)?;
                reg_set_sz(root, &menu_root, Some("Icon"), &ico_str, false)?;
                reg_set_sz(root, &menu_root, Some("SubCommands"), "", false)?;

                add_menu_item(
                    root,
                    &format!("{menu_root}\\shell\\01_pack"),
                    "Add to archive...",
                    &ico_str,
                    &format!("\"{ui_str}\" --pack \"%1\""),
                )?;
                add_menu_item(
                    root,
                    &format!("{menu_root}\\shell\\02_pack7z"),
                    "Add to .7z here",
                    &ico_str,
                    &format!("\"{ui_str}\" --quick-pack-7z \"%1\""),
                )?;
                add_menu_item(
                    root,
                    &format!("{menu_root}\\shell\\03_packzip"),
                    "Add to .zip here",
                    &ico_str,
                    &format!("\"{ui_str}\" --quick-pack-zip \"%1\""),
                )?;
                add_menu_item(
                    root,
                    &format!("{menu_root}\\shell\\04_open"),
                    "Open in CrabPack",
                    &ico_str,
                    &format!("\"{ui_str}\" \"%1\""),
                )?;
            }

            // Directory background context menu
            let bg_key = format!("{cls_prefix}\\Directory\\Background\\shell\\CrabPack");
            reg_set_sz(root, &bg_key, None, "Open CrabPack here", false)?;
            reg_set_sz(root, &bg_key, Some("Icon"), &ico_str, false)?;
            reg_set_sz(
                root,
                &format!("{bg_key}\\command"),
                None,
                &format!("\"{ui_str}\" \"%V\""),
                false,
            )?;

            // Rich Archive Actions via SystemFileAssociations
            for ext in ARCHIVE_SHELL_EXTS {
                let menu_root = format!("{cls_prefix}\\SystemFileAssociations\\.{ext}\\shell\\CrabPack");
                reg_delete_tree(root, &menu_root);
                reg_set_sz(root, &menu_root, Some("MUIVerb"), "CrabPack", false)?;
                reg_set_sz(root, &menu_root, Some("Icon"), &ico_str, false)?;
                reg_set_sz(root, &menu_root, Some("SubCommands"), "", false)?;

                add_menu_item(
                    root,
                    &format!("{menu_root}\\shell\\01_open"),
                    "Open with CrabPack",
                    &ico_str,
                    &format!("\"{ui_str}\" \"%1\""),
                )?;
                add_menu_item(
                    root,
                    &format!("{menu_root}\\shell\\02_extract_here"),
                    "Extract Here",
                    &ico_str,
                    &format!("\"{ui_str}\" --extract-here \"%1\""),
                )?;
                add_menu_item(
                    root,
                    &format!("{menu_root}\\shell\\03_extract_dir"),
                    "Extract to folder\\",
                    &ico_str,
                    &format!("\"{ui_str}\" --extract-dir \"%1\""),
                )?;
                add_menu_item(
                    root,
                    &format!("{menu_root}\\shell\\04_extract_dlg"),
                    "Extract files...",
                    &ico_str,
                    &format!("\"{ui_str}\" --extract-dialog \"%1\""),
                )?;
                add_menu_item(
                    root,
                    &format!("{menu_root}\\shell\\05_test"),
                    "Test archive integrity",
                    &ico_str,
                    &format!("\"{ui_str}\" --test \"%1\""),
                )?;
            }
        }

        // 3. File Associations
        let mut assoc_count = 0usize;
        if cfg.file_associations {
            for ext in FILE_ASSOC_EXTS {
                let ext_key = format!("{cls_prefix}\\.{ext}");
                reg_set_sz(root, &ext_key, None, "CrabPack.Archive", false)?;
                assoc_count += 1;
            }
        }

        // 4. Add/Remove Programs (Apps & Features) entry
        let uninst_key = "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\CrabPack";
        reg_set_sz(root, uninst_key, Some("DisplayName"), APP_NAME, false)?;
        reg_set_sz(root, uninst_key, Some("DisplayVersion"), env!("CARGO_PKG_VERSION"), false)?;
        reg_set_sz(root, uninst_key, Some("Publisher"), DEVELOPER_NAME, false)?;
        reg_set_sz(root, uninst_key, Some("DisplayIcon"), &ico_str, false)?;
        reg_set_sz(root, uninst_key, Some("URLInfoAbout"), YOUTUBE_URL, false)?;
        reg_set_sz(
            root,
            uninst_key,
            Some("InstallLocation"),
            &cfg.install_dir.display().to_string(),
            false,
        )?;
        reg_set_sz(
            root,
            uninst_key,
            Some("UninstallString"),
            &format!("\"{ui_str}\" --uninstall"),
            false,
        )?;

        // 5. PATH registration
        let mut path_updated = false;
        if cfg.add_to_path {
            let env_key = match cfg.scope {
                InstallScope::CurrentUser => "Environment",
                InstallScope::SystemWide => {
                    "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment"
                }
            };
            let dir_str = cfg.install_dir.display().to_string();
            let existing = reg_query_sz(root, env_key, "Path").unwrap_or_default();
            let already = existing
                .split(';')
                .any(|seg| seg.trim().eq_ignore_ascii_case(&dir_str));
            if !already {
                let next = if existing.trim().is_empty() {
                    dir_str
                } else if existing.trim_end().ends_with(';') {
                    format!("{existing}{dir_str}")
                } else {
                    format!("{existing};{dir_str}")
                };
                if reg_set_sz(root, env_key, Some("Path"), &next, true).is_ok() {
                    path_updated = true;
                }
            } else {
                path_updated = true;
            }
        }

        // 6. Shortcuts
        if cfg.start_menu_shortcut {
            let sm_dir = match cfg.scope {
                InstallScope::SystemWide => PathBuf::from(
                    r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\CrabPack",
                ),
                InstallScope::CurrentUser => std::env::var("APPDATA")
                    .map(|a| PathBuf::from(a).join(r"Microsoft\Windows\Start Menu\Programs\CrabPack"))
                    .unwrap_or_else(|_| cfg.install_dir.clone()),
            };
            create_shortcut(
                &sm_dir.join("CrabPack.lnk"),
                ui_exe,
                ico_path,
                "CrabPack File Archiver — Developed by BhumiDesk Expert",
            );
        }
        if cfg.desktop_shortcut {
            let desk = match cfg.scope {
                InstallScope::SystemWide => PathBuf::from(r"C:\Users\Public\Desktop"),
                InstallScope::CurrentUser => std::env::var("USERPROFILE")
                    .map(|h| PathBuf::from(h).join("Desktop"))
                    .unwrap_or_else(|_| cfg.install_dir.clone()),
            };
            create_shortcut(
                &desk.join("CrabPack.lnk"),
                ui_exe,
                ico_path,
                "CrabPack File Archiver — Developed by BhumiDesk Expert",
            );
        }

        refresh_shell();

        Ok(InstallReport {
            scope: cfg.scope,
            install_dir: cfg.install_dir.clone(),
            context_menu_registered: cfg.context_menu,
            associations_registered: assoc_count,
            path_updated,
        })
    }

    pub fn uninstall_shell(scope: InstallScope) {
        let root = root_hkey(scope);
        let cls_prefix = "Software\\Classes";
        reg_delete_tree(root, &format!("{cls_prefix}\\CrabPack.Archive"));
        reg_delete_tree(root, &format!("{cls_prefix}\\*\\shell\\CrabPack"));
        reg_delete_tree(root, &format!("{cls_prefix}\\Directory\\shell\\CrabPack"));
        reg_delete_tree(
            root,
            &format!("{cls_prefix}\\Directory\\Background\\shell\\CrabPack"),
        );
        for ext in ARCHIVE_SHELL_EXTS {
            reg_delete_tree(
                root,
                &format!("{cls_prefix}\\SystemFileAssociations\\.{ext}\\shell\\CrabPack"),
            );
        }
        reg_delete_tree(
            root,
            "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\CrabPack",
        );
        refresh_shell();
    }
}

pub fn is_process_elevated() -> bool {
    #[cfg(windows)]
    {
        win::is_elevated()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

pub fn relaunch_elevated(exe: &Path, args: &str) -> CrabResult<()> {
    #[cfg(windows)]
    {
        win::run_elevated(exe, args)
    }
    #[cfg(not(windows))]
    {
        let _ = (exe, args);
        Err(CrabError::Unsupported("UAC elevation is Windows-only".into()))
    }
}

fn copy_if_different(src: &Path, dst: &Path) -> CrabResult<()> {
    let same = std::fs::canonicalize(src).ok() == std::fs::canonicalize(dst).ok();
    if !same {
        std::fs::copy(src, dst)?;
    }
    Ok(())
}

pub fn install_windows_integration(
    cfg: &ShellInstallConfig,
    ui_exe_bytes_or_src: Result<&Path, &[u8]>,
    cli_exe_bytes_or_src: Option<Result<&Path, &[u8]>>,
    ico_bytes: &[u8],
) -> CrabResult<InstallReport> {
    std::fs::create_dir_all(&cfg.install_dir)?;

    let ui_dst = cfg.install_dir.join("crabpack-ui.exe");
    match ui_exe_bytes_or_src {
        Ok(src) => copy_if_different(src, &ui_dst)?,
        Err(bytes) => std::fs::write(&ui_dst, bytes)?,
    }

    let cli_dst = cfg.install_dir.join("crabpack.exe");
    if let Some(cli_src) = cli_exe_bytes_or_src {
        match cli_src {
            Ok(src) => copy_if_different(src, &cli_dst)?,
            Err(bytes) => std::fs::write(&cli_dst, bytes)?,
        }
    }

    let ico_dst = cfg.install_dir.join("crabpack.ico");
    std::fs::write(&ico_dst, ico_bytes)?;

    let notice = format!(
        "{APP_NAME} — {DEVELOPER_NAME}\nOfficial YouTube: {YOUTUBE_URL}\n\n{ZERO_TELEMETRY_SUMMARY}\n\n{LICENSE_AGREEMENT}\n\n{USER_AGREEMENT}\n"
    );
    std::fs::write(cfg.install_dir.join("LICENSE_AND_PRIVACY.txt"), notice)?;

    #[cfg(windows)]
    {
        win::register_shell_and_install(cfg, &ui_dst, &ico_dst)
    }
    #[cfg(not(windows))]
    {
        Err(CrabError::Unsupported(
            "Windows shell integration requires Windows".into(),
        ))
    }
}

pub fn uninstall_windows_integration(scope: InstallScope) -> CrabResult<()> {
    #[cfg(windows)]
    {
        win::uninstall_shell(scope);
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = scope;
        Err(CrabError::Unsupported(
            "Windows shell integration requires Windows".into(),
        ))
    }
}
