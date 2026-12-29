<p align="center">
  <img src="logo-brand%20ui-%20developed%20by%20BhumiDesk%20Expert.png" alt="CrabPack File Archiver — Developed by BhumiDesk Expert" width="280" />
</p>

<h1 align="center">CrabPack File Archiver</h1>

<p align="center">
  <strong>Faster Than Legacy • 100% Pure Rust • Adaptive Low-Spec Performance • Zero Telemetry</strong><br/>
  Developed by <strong>BhumiDesk Expert</strong> •
  <a href="https://youtube.com/@ebhumi?si=xR3dB6s4a6tZLDp2">YouTube (@ebhumi)</a> •
  <a href="docs/FEATURES.md">Full Feature Guide</a> •
  <a href="PRIVACY.md">User Agreement & Privacy</a> •
  <a href="LICENSE.md">License</a>
</p>

---

## Why CrabPack?

**CrabPack** is a high-speed, modern WinRAR alternative written in **100% Pure Rust** with zero C/C++ `*-sys` library dependencies and zero external DLLs. Compiled with full `opt-level = 3` and fat LTO, it delivers multi-threaded compression on modern CPUs while automatically scaling memory and thread usage down for low-spec PCs.

- **Pure-Rust Engine — Zero C Dependencies**: Native pure-Rust decompression and archive handling across 25+ formats and WinRAR extensions.
- **Zero Telemetry & Zero Data Collection**: Runs **100% offline**—no analytics, no usage tracking, no crash uploads, no background network calls.
- **Modern Snappy Desktop UI (`crabpack-ui.exe`)**: Branded startup splash screen, dark/light themes (*Midnight Slate*, *Nordic Light*, *Obsidian Contrast*), live `%` / MiB/s / Elapsed / Remaining ETA progress bar, instant window resize settling, persistent settings, and built-in UTF-8 / Hex file preview.
- **One-Click System-Wide Windows Installer (`crabpack-setup.exe`)**: Install per-user (`%LOCALAPPDATA%\Programs\CrabPack`) or system-wide (`C:\Program Files\CrabPack`) with **Windows Explorer Right-Click Context Menus**, file associations, Start Menu/Desktop shortcuts, and CLI `PATH` integration.
- **Eco Low-Spec Mode**: Caps RAM buffers (64 KiB I/O, 4 MiB dict) and worker threads cleanly so older laptops stay responsive.

---

## Supported Formats

- **Read, Extract, Test & In-Archive Search**:
  `RAR5` (`m0`–`m5`, solid, Delta/E8/E8E9/ARM filters, RAR5 SFX `.exe`), `RAR4` Store (`0x30`), `7z` (`LZMA`/`LZMA2`/`AES-256`/7z SFX), `ZIP`/`ZIPX`/`APK`/`JAR`/`DOCX`/`EPUB`/ZIP SFX, `CPK` Solid (CrabPack native AES-256-GCM + BLAKE3 + XOR parity), `CAB`, `ISO`/`IMG` (ISO-9660 + Joliet), `LHA`/`LZH`, `AR`/`DEB`, `TAR`, `TAR.GZ`/`TGZ`, `TAR.BZ2`/`TBZ2`, `TAR.XZ`/`TXZ`, `TAR.ZST`/`TZST`, `TAR.LZ4`/`TLZ4`, `TAR.LZMA`/`TLZ`, `GZ`, `BZ2`, `XZ`, `ZST`, `LZ4`, `LZMA`.
- **Create Archives**:
  `7z`, `ZIP`, `CPK` (LZ4 / Deflate / LZMA2), `CAB` (MSZIP / Store), `TAR`, `TAR.GZ`, `TAR.XZ`, `TAR.LZ4`.

---

## Windows Context Menu & One-Click Installer

Launch **`crabpack-setup.exe`** (or click **Install / Shell** inside `crabpack-ui.exe`) for WinRAR-style Windows Explorer integration:
- **Files & Folders right-click -> CrabPack**: *Add to archive...*, *Add to .7z here*, *Add to .zip here*, *Open in CrabPack*
- **Archives right-click -> CrabPack**: *Open with CrabPack*, *Extract Here*, *Extract to folder\\*, *Extract files...*, *Test archive integrity*
- **Folder background**: *Open CrabPack here*

---

## Desktop Utilities Included

- **In-Archive Content Search (`Find` / `Ctrl+F`)**: Search text or hex inside compressed archives without extracting to disk.
- **In-Archive File Preview**: Double-click any file inside an archive to inspect UTF-8 text (up to 128 KiB) or a binary Hex + ASCII dump.
- **Archive Converter (`Convert`)**: Repackage any supported archive (e.g. `.rar` / `.iso` / `.cab` -> `.7z` / `.zip` / `.cpk` / `.tar.lz4`).
- **Built-in Codec Benchmark (`Bench`)**: Compare single-thread vs multi-thread MiB/s throughput on your hardware.
- **Security Hardening**: Zip-Slip traversal prevention, reserved Windows device name checks (`CON`, `PRN`, `NUL`, etc.), and symlink-escape verification.

---

## CLI Quick Reference (`crabpack.exe`)

```powershell
crabpack.exe formats
crabpack.exe l winrar-x64-730.exe
crabpack.exe a backup.cpk .\my_folder --codec lz4 --eco
crabpack.exe a archive.7z .\my_folder -p secret123 --encrypt-headers
crabpack.exe a package.cab .\my_folder
crabpack.exe x archive.rar .\out_dir
crabpack.exe i archive.7z "search term"
crabpack.exe t archive.7z
crabpack.exe conv legacy.rar modern.7z
crabpack.exe bench
crabpack.exe install          # Current-user Explorer context menu & PATH
crabpack.exe install --system # System-wide install (run as Administrator)
```

---

## Build from Source (Pure Rust)

```powershell
# 1. Build core, CLI, and desktop UI
cargo build --release -p crabpack-core -p crabpack-cli -p crabpack-ui

# 2. Build standalone single-file GUI installer embedding crabpack-ui.exe & crabpack.exe
cargo build --release -p crabpack-setup
```

Release outputs in `target\release\`:
- `crabpack-ui.exe` — Modern desktop archiver UI
- `crabpack.exe` — Console archiver utility
- `crabpack-setup.exe` — One-click WinRAR-style Windows installer

---

## Privacy, License & Links

- **Developer**: BhumiDesk Expert
- **YouTube**: <https://youtube.com/@ebhumi?si=xR3dB6s4a6tZLDp2>
- **Privacy**: [Zero Telemetry & Zero Data Collection Policy](PRIVACY.md)
- **License**: Dual-licensed under [MIT OR Apache-2.0](LICENSE.md)
