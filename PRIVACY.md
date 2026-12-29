# User Agreement & Zero-Telemetry Privacy Policy

**CrabPack File Archiver** — Developed by **BhumiDesk Expert**  
YouTube: <https://youtube.com/@ebhumi?si=xR3dB6s4a6tZLDp2>

---

## Zero Telemetry & Zero Data Collection Guarantee

CrabPack is engineered as a **100% offline, privacy-first utility**:

1. **Zero Telemetry**: CrabPack sends **no analytics, metrics, usage events, or hardware fingerprints** anywhere.
2. **Zero Data Collection**: Filenames, archive contents, passwords, directory paths, and preferences never leave your machine.
3. **Zero Outbound Network Connections**: `crabpack-core`, `crabpack.exe`, `crabpack-ui.exe`, and `crabpack-setup.exe` do not embed tracking SDKs or perform background update pings.
4. **Local-Only Settings**: UI preferences (theme, thread limit, Eco Low-Spec mode, default format/level, and agreement acceptance) are saved locally in `%APPDATA%\Crabpack\settings.json` (or `~/.config/crabpack/settings.json`).

---

## End-User Agreement

By installing or using CrabPack, you agree to the following terms:

- **Free Local & Commercial Use**: You may use CrabPack freely across personal, academic, and commercial machines under the [MIT OR Apache-2.0 License](LICENSE.md).
- **Password Responsibility**: Archive encryption (`CPK` AES-256-GCM, `7z` AES-256, `ZIP` AES) is strictly client-side with no backdoors or password recovery service. Always back up important credentials safely.
- **Safe Extraction**: CrabPack enforces Zip-Slip path traversal blocking, Windows reserved-name filtering, and symlink-escape verification. Users remain responsible for verifying extracted executables before running them.
