pub const APP_NAME: &str = "CrabPack File Archiver";
pub const DEVELOPER_NAME: &str = "BhumiDesk Expert";
pub const YOUTUBE_URL: &str = "https://youtube.com/@ebhumi?si=xR3dB6s4a6tZLDp2";
pub const TAGLINE: &str = "Faster Than Legacy • Built in 100% Pure Rust";

pub const ZERO_TELEMETRY_SUMMARY: &str = "\
ZERO TELEMETRY & NO DATA COLLECTION GUARANTEE
- 100% Offline Execution: CrabPack performs NO analytics, NO usage tracking, NO crash report uploads, and NO background update pings.
- Zero Network Calls: Neither the core engine, CLI, UI, nor installer opens outbound network sockets or contacts remote servers.
- Local-Only Settings: Your UI preferences (theme, thread cap, Eco mode, agreement acceptance) are stored solely in a local JSON file on your device and never leave your PC.
- Full Password Control: Archive encryption (AES-256-GCM / 7z AES-256) uses only your local password with zero key escrow or recovery backdoors.";

pub const LICENSE_AGREEMENT: &str = "\
CRABPACK SOFTWARE LICENSE AGREEMENT (MIT OR APACHE-2.0)
Developed by BhumiDesk Expert

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the \"Software\"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, subject to the following conditions:

1. Attribution: The copyright/origin notice identifying BhumiDesk Expert and the license terms shall be included in all copies or substantial portions of the Software.
2. Dual License: You may choose to use this Software under either the MIT License or the Apache License, Version 2.0.
3. No Warranty: THE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.";

pub const USER_AGREEMENT: &str = "\
END-USER AGREEMENT & RESPONSIBLE USE TERMS

By installing or using CrabPack File Archiver (\"CrabPack\"), developed by BhumiDesk Expert, you agree to the following terms:

1. Local & Commercial Use: You may freely install and use CrabPack on personal, educational, and commercial workstations, both per-user and system-wide.
2. Privacy & Zero Data Collection: CrabPack contains zero telemetry, zero ads, and zero tracking code. BhumiDesk Expert collects no personal information, filenames, diagnostics, or system identifiers from your machine.
3. Password & Data Responsibility: Encrypted archives (CPK AES-256-GCM, 7z AES-256, ZIP AES) cannot be recovered if you forget the password. Always retain verified backups of critical archives.
4. Security & Untrusted Archives: Although CrabPack enforces Zip-Slip path traversal blocking, Windows reserved-name filtering, and symlink-escape guards, exercise standard caution before executing extracted third-party programs.
5. Official Channel: Documentation, updates, and guides are shared via BhumiDesk Expert (YouTube: https://youtube.com/@ebhumi?si=xR3dB6s4a6tZLDp2).";
