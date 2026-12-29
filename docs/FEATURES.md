# CrabPack Architecture & Features Deep Dive

Developed by **BhumiDesk Expert** • YouTube: <https://youtube.com/@ebhumi?si=xR3dB6s4a6tZLDp2>

---

## Workspace Crates

| Crate | Purpose |
| :--- | :--- |
| `crates/crabpack-core` | 100% Pure-Rust archive engine (codecs, format parsers, CPK, RAR5 decoder, ResourceGovernor, security path guards, Windows shell installer) |
| `crates/crabpack-cli` | `crabpack.exe` console utility (`a`, `x`, `e`, `l`, `t`, `i`, `conv`, `info`, `bench`, `formats`, `about`, `install`, `uninstall`) |
| `crates/crabpack-ui` | `crabpack-ui.exe` hardware-accelerated `eframe`/`egui` desktop explorer with drag-and-drop, splash screen, 3 themes, preview modal, and live progress/ETA |
| `crates/crabpack-setup` | `crabpack-setup.exe` standalone single-file WinRAR-style Windows installer embedding compressed `crabpack-ui.exe` and `crabpack.exe` |

---

## Supported Formats & Capabilities

| Format / Extensions | Read / List | Extract | Create | Test | Search | Notes |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **7z** (`.7z`, `.cb7`, 7z SFX `.exe`) | Yes | Yes | Yes | Yes | Yes | LZMA, LZMA2, BCJ, PPMd, Brotli, AES-256 + encrypted headers |
| **ZIP** (`.zip`, `.zipx`, `.cbz`, `.jar`, `.apk`, `.docx`, `.xlsx`, `.pptx`, `.epub`, `.nupkg`, `.whl`, ZIP SFX `.exe`) | Yes | Yes | Yes | Yes | Yes | High-speed Deflate (`zlib-rs`), LZMA, XZ, AES-256 |
| **CPK** (`.cpk`, CPK SFX `.exe`) | Yes | Yes | Yes | Yes | Yes | Native parallel solid format (LZ4 / Deflate / LZMA2), AES-256-GCM, BLAKE3 + XOR parity recovery |
| **RAR5** (`.rar`, `.cbr`, RAR5 SFX `.exe`) | Yes | Yes | — | Yes | Yes | Pure-Rust RAR5 decoder (`m0`–`m5`, solid window, Delta / E8 / E8E9 / ARM filters) |
| **RAR4** (`.rar`, `.cbr`, RAR4 SFX `.exe`) | Yes | Store (`0x30`) | — | Yes | Store | Header inspection for all RAR4; extraction for uncompressed `0x30` |
| **CAB** (`.cab`) | Yes | Yes | Yes | Yes | Yes | Pure-Rust Microsoft Cabinet (Store / MSZIP / LZX) |
| **ISO-9660 / Joliet** (`.iso`, `.img`) | Yes | Yes | — | Yes | Yes | Sector-16 `CD001` probe, Joliet UTF-16BE filenames |
| **LHA / LZH** (`.lha`, `.lzh`) | Yes | Yes | — | Yes | Yes | Pure-Rust `lh0`, `lh1`, `lh4`–`lh7`, `lzs`, `lz5`, `pm1`, `pm2` |
| **Unix `ar` / Debian** (`.ar`, `.a`, `.deb`) | Yes | Yes | — | Yes | Yes | Inspects and extracts `.deb` control/data archives |
| **TAR + Compressed Streams** (`.tar`, `.tar.gz`/`.tgz`, `.tar.bz2`/`.tbz2`, `.tar.xz`/`.txz`, `.tar.zst`/`.tzst`, `.tar.lz4`/`.tlz4`, `.tar.lzma`/`.tlz`) | Yes | Yes | `TAR`, `TAR.GZ`, `TAR.XZ`, `TAR.LZ4` | Yes | Yes | Full stream & multi-dot archive support |
| **Single Streams** (`.gz`, `.bz2`, `.xz`, `.zst`, `.lz4`, `.lzma`) | Yes | Yes | — | Yes | Yes | Stream decompression, integrity check & content search |

---

## Low-Spec & High-Throughput Tuning (`ResourceGovernor`)

`ResourceGovernor` automatically inspects physical RAM and CPU threads:
- **Eco Low-Spec Mode** (enabled manually via `Eco: ON` / `--eco` or automatically on `<= 4 GiB` RAM / `<= 2` threads / low free RAM):
  - Caps worker threads to `1..2`, limits I/O buffers to 64 KiB, solid blocks to 512 KiB, and LZMA dictionary to 4 MiB, while disabling UI transition animations.
- **Workstation Mode**:
  - Scales parallel Rayon compression pools up to 16 threads with 512 KiB I/O buffers and 32 MiB dictionaries.

---

## Windows Context Menu & System Integration

Both **`crabpack-setup.exe`** and **`crabpack-ui.exe` (`Install / Shell`)** provide one-click registration:
- **Right-click any file or folder**: `CrabPack` -> *Add to archive...*, *Add to .7z here*, *Add to .zip here*, *Open in CrabPack*
- **Right-click folder background**: *Open CrabPack here*
- **Right-click supported archives**: *Open with CrabPack*, *Extract Here*, *Extract to folder\*, *Extract files...*, *Test archive integrity*
- **Per-user (`HKCU`) or System-wide (`HKLM` + `C:\Program Files\CrabPack`)** with automatic UAC prompt and clean uninstall support from **Apps & Features**.

---

## Security & Hardening

- **Zip-Slip & Traversal Blocker**: Rejects `..`, drive letters (`C:`), UNC prefixes, null bytes, and Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`).
- **Symlink-Escape Defense**: Verifies every directory component with `canonicalize()` before writing extracted files and removes pre-existing symlinks on overwrite.
- **Zero Telemetry**: 100% offline binaries with zero analytics or network access.
