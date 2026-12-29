pub mod error;
pub mod formats;
pub mod legal;
pub mod ops;
pub mod order;
pub mod security;
pub mod types;
pub mod windows_shell;

pub use error::{CrabError, CrabResult};
pub use ops::{
    convert_archive, create_archive, default_output_for_inputs, extract_archive, format_bytes,
    inspect_and_list, run_benchmark, search_archive, test_archive,
};
pub use security::{ResourceGovernor, sanitize_archive_path};
pub use types::{
    ArchiveEntry, ArchiveFormat, ArchiveInfo, BenchmarkReport, CancelToken, CodecKind,
    CompressionLevel, CreateOptions, ExtractOptions, OverwritePolicy, ProgressCallback,
    ProgressUpdate, SearchMatch, SearchOptions, TestReport,
};

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("crabpack_test_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_zip_slip_rejected() {
        assert!(sanitize_archive_path("../evil.txt").is_err());
        assert!(sanitize_archive_path("foo/../../bar.txt").is_err());
        assert!(sanitize_archive_path("C:\\Windows\\win.ini").is_err());
        assert!(sanitize_archive_path("CON.txt").is_err());
        assert!(sanitize_archive_path("folder/safe_file.txt").is_ok());
    }

    #[test]
    fn test_solid_order_groups_text_before_media() {
        assert!(order::solid_order_key("notes.txt") < order::solid_order_key("photo.png"));
        assert!(order::solid_order_key("main.rs") < order::solid_order_key("clip.mp4"));
    }

    #[test]
    fn test_roundtrip_zip_7z_cpk_targz_and_search() {
        let root = temp_dir("roundtrip");
        let src = root.join("src");
        std::fs::create_dir_all(src.join("nested")).unwrap();
        std::fs::write(src.join("hello.txt"), b"Hello Crabpack pure Rust engine!\nLine 2").unwrap();
        std::fs::write(src.join("nested/data.json"), br#"{"app":"crabpack","fast":true}"#).unwrap();

        let formats = [
            (ArchiveFormat::Zip, "out.zip", None),
            (ArchiveFormat::SevenZ, "out.7z", Some("secret123".to_string())),
            (ArchiveFormat::Cpk, "out.cpk", Some("cpkpass".to_string())),
            (ArchiveFormat::TarGz, "out.tar.gz", None),
        ];

        for (idx, (fmt, fname, pw)) in formats.into_iter().enumerate() {
            let arc = root.join(fname);
            let opts = CreateOptions {
                format: fmt,
                level: CompressionLevel::Normal,
                cpk_codec: CodecKind::Lz4,
                solid: true,
                smart_order: true,
                password: pw.clone(),
                encrypt_headers: pw.is_some(),
                recovery_parity: true,
                comment: Some("Crabpack test comment".into()),
                threads: Some(2),
                eco_mode: true,
                exclude_patterns: vec![],
            };
            create_archive(&[src.clone()], &arc, &opts, None, None).unwrap();

            let (info, entries) = inspect_and_list(&arc, pw.as_deref()).unwrap();
            assert_eq!(info.format, fmt);
            assert!(entries.iter().any(|e| e.path.ends_with("hello.txt")));

            let report = test_archive(&arc, pw.as_deref(), None, None).unwrap();
            assert!(report.failed_entries.is_empty(), "failed in {fname}: {:?}", report.failed_entries);

            let matches = search_archive(
                &arc,
                &SearchOptions {
                    query: "Crabpack".into(),
                    case_sensitive: false,
                    hex_mode: false,
                    password: pw.clone(),
                    max_matches: 10,
                },
                None,
            )
            .unwrap();
            assert!(!matches.is_empty(), "expected search hit in {fname}");

            let out_dir = root.join(format!("ext_{idx}"));
            let count = extract_archive(
                &arc,
                &out_dir,
                &ExtractOptions {
                    password: pw,
                    ..Default::default()
                },
                None,
                None,
            )
            .unwrap();
            assert_eq!(count, 2);
            let extracted_txt = std::fs::read_to_string(out_dir.join("src/hello.txt")).unwrap();
            assert!(extracted_txt.contains("Hello Crabpack"));
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_progress_callback_emits_bytes_for_7z_and_zip() {
        use std::sync::{Arc, Mutex};
        let root = temp_dir("progress");
        let src = root.join("payload.bin");
        std::fs::write(&src, vec![b'A'; 256 * 1024]).unwrap();

        for (fmt, name) in [(ArchiveFormat::SevenZ, "p.7z"), (ArchiveFormat::Zip, "p.zip")] {
            let arc = root.join(name);
            let seen: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));
            let seen_c = seen.clone();
            let cb: ProgressCallback = Arc::new(move |u| {
                seen_c.lock().unwrap().push(u.bytes_done);
            });
            let opts = CreateOptions {
                format: fmt,
                level: CompressionLevel::Fastest,
                solid: true,
                ..Default::default()
            };
            create_archive(&[src.clone()], &arc, &opts, Some(&cb), None).unwrap();
            let vals = seen.lock().unwrap().clone();
            assert!(
                vals.iter().any(|&b| b > 0),
                "expected >0 progress bytes for {name}, got {vals:?}"
            );
            assert_eq!(vals.last().copied(), Some(256 * 1024));
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_rar5_sfx_inspection_and_verify() {
        let exe = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("winrar-x64-730.exe");
        if exe.exists() {
            let (info, entries) = inspect_and_list(&exe, None).unwrap();
            assert_eq!(info.format, ArchiveFormat::RarSfx);
            assert!(info.sfx_offset.is_some());
            assert!(entries.iter().any(|e| e.path.eq_ignore_ascii_case("WinRAR.exe")));

            let report = test_archive(&exe, None, None, None).unwrap();
            assert_eq!(
                report.failed_entries,
                Vec::<(String, String)>::new(),
                "RAR5 SFX verification failed: {:?}",
                report.failed_entries
            );
            assert_eq!(report.verified_entries, entries.len());

            let out = temp_dir("rar5_sfx_ext");
            let ext_count = extract_archive(
                &exe,
                &out,
                &ExtractOptions {
                    selected_entries: Some(vec!["WinRAR.exe".into()]),
                    ..Default::default()
                },
                None,
                None,
            )
            .unwrap();
            assert_eq!(ext_count, 1);
            assert!(out.join("WinRAR.exe").is_file());
            let _ = std::fs::remove_dir_all(&out);
        }
    }

    #[test]
    fn test_cab_and_tar_lz4_roundtrip() {
        let root = temp_dir("cab_lz4");
        let src = root.join("payload");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(
            src.join("notes.txt"),
            b"Crabpack pure-Rust CAB & TAR.LZ4 verification payload!",
        )
        .unwrap();

        for (fmt, fname) in [
            (ArchiveFormat::Cab, "pack.cab"),
            (ArchiveFormat::TarLz4, "pack.tar.lz4"),
        ] {
            let arc = root.join(fname);
            let opts = CreateOptions {
                format: fmt,
                level: CompressionLevel::Normal,
                ..Default::default()
            };
            create_archive(&[src.clone()], &arc, &opts, None, None).unwrap();

            let (info, entries) = inspect_and_list(&arc, None).unwrap();
            assert_eq!(info.format, fmt);
            assert!(entries.iter().any(|e| e.path.ends_with("notes.txt")));

            let report = test_archive(&arc, None, None, None).unwrap();
            assert!(
                report.failed_entries.is_empty(),
                "failed testing {fname}: {:?}",
                report.failed_entries
            );

            let matches = search_archive(
                &arc,
                &SearchOptions {
                    query: "TAR.LZ4".into(),
                    case_sensitive: true,
                    hex_mode: false,
                    password: None,
                    max_matches: 5,
                },
                None,
            )
            .unwrap();
            assert!(!matches.is_empty(), "search miss in {fname}");

            let out = root.join(format!("out_{}", fmt.default_extension()));
            let count = extract_archive(&arc, &out, &ExtractOptions::default(), None, None).unwrap();
            assert!(count >= 1);
            let got = std::fs::read_to_string(out.join("payload/notes.txt")).unwrap();
            assert!(got.contains("CAB & TAR.LZ4"));
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_ar_and_iso_parse_and_extract() {
        let root = temp_dir("ar_iso");

        // 1. Minimal valid Unix `ar` archive
        let ar_path = root.join("sample.a");
        {
            let f = std::fs::File::create(&ar_path).unwrap();
            let mut builder = ar::Builder::new(f);
            let data = b"Hello AR format!";
            let mut header = ar::Header::new(b"hello.txt".to_vec(), data.len() as u64);
            header.set_mode(0o644);
            builder.append(&header, &data[..]).unwrap();
        }
        let (ar_info, ar_entries) = inspect_and_list(&ar_path, None).unwrap();
        assert_eq!(ar_info.format, ArchiveFormat::Ar);
        assert_eq!(ar_entries.len(), 1);
        assert_eq!(ar_entries[0].path, "hello.txt");
        let ar_out = root.join("ar_out");
        assert_eq!(
            extract_archive(&ar_path, &ar_out, &ExtractOptions::default(), None, None).unwrap(),
            1
        );
        assert_eq!(
            std::fs::read(ar_out.join("hello.txt")).unwrap(),
            b"Hello AR format!"
        );

        // 2. Minimal valid ISO-9660 disc image (sectors 0..19)
        let iso_path = root.join("disc.iso");
        {
            const SEC: usize = 2048;
            let mut img = vec![0u8; 20 * SEC];
            let pvd = &mut img[16 * SEC..17 * SEC];
            pvd[0] = 1; // Primary Volume Descriptor
            pvd[1..6].copy_from_slice(b"CD001");
            pvd[6] = 1;
            pvd[128..130].copy_from_slice(&2048u16.to_le_bytes()); // logical block size
            // Root directory record at offset 156 (34 bytes) -> extent sector 18, size 2048
            pvd[156] = 34;
            pvd[158..162].copy_from_slice(&18u32.to_le_bytes());
            pvd[166..170].copy_from_slice(&2048u32.to_le_bytes());
            pvd[181] = 0x02; // dir flag
            pvd[188] = 1;
            pvd[189] = 0;

            // Volume Descriptor Set Terminator at sector 17
            let vdst = &mut img[17 * SEC..18 * SEC];
            vdst[0] = 255;
            vdst[1..6].copy_from_slice(b"CD001");
            vdst[6] = 1;

            // Root dir sector 18: `.`, `..`, and `README.TXT;1` -> sector 19
            let dir = &mut img[18 * SEC..19 * SEC];
            dir[0] = 34;
            dir[2..6].copy_from_slice(&18u32.to_le_bytes());
            dir[10..14].copy_from_slice(&2048u32.to_le_bytes());
            dir[25] = 0x02;
            dir[32] = 1;
            dir[33] = 0;

            let file_rec_off = 34usize;
            let name = b"README.TXT;1";
            let rec_len = 33 + name.len() + if (33 + name.len()) % 2 == 1 { 1 } else { 0 };
            dir[file_rec_off] = rec_len as u8;
            dir[file_rec_off + 2..file_rec_off + 6].copy_from_slice(&19u32.to_le_bytes());
            let file_data = b"ISO-9660 pure Rust test!";
            dir[file_rec_off + 10..file_rec_off + 14]
                .copy_from_slice(&(file_data.len() as u32).to_le_bytes());
            dir[file_rec_off + 25] = 0; // regular file
            dir[file_rec_off + 32] = name.len() as u8;
            dir[file_rec_off + 33..file_rec_off + 33 + name.len()].copy_from_slice(name);

            img[19 * SEC..19 * SEC + file_data.len()].copy_from_slice(file_data);
            std::fs::write(&iso_path, &img).unwrap();
        }
        let (iso_info, iso_entries) = inspect_and_list(&iso_path, None).unwrap();
        assert_eq!(iso_info.format, ArchiveFormat::Iso);
        assert!(iso_entries.iter().any(|e| e.path == "README.TXT"));
        let iso_out = root.join("iso_out");
        assert_eq!(
            extract_archive(&iso_path, &iso_out, &ExtractOptions::default(), None, None).unwrap(),
            1
        );
        assert_eq!(
            std::fs::read(iso_out.join("README.TXT")).unwrap(),
            b"ISO-9660 pure Rust test!"
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
