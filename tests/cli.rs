use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use manifest_guard::{FileEntry, Manifest, Sha256Digest};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

const BIN: &str = env!("CARGO_BIN_EXE_manifest-guard");
const MANIFEST_NAME: &str = "MANIFEST.json";

type ZipEntry = (String, Vec<u8>);
type ZipEntries = Vec<ZipEntry>;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> io::Result<Self> {
        static NEXT_ID: AtomicU64 = AtomicU64::new(0);

        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos());
        let mut path = std::env::temp_dir();
        path.push(format!(
            "manifest-guard-{label}-{}-{nanos}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, bytes)
}

fn run_pack(directory: &Path, archive: &Path) -> io::Result<Output> {
    Command::new(BIN)
        .arg("pack")
        .arg(directory)
        .arg(archive)
        .output()
}

fn run_verify(archive: &Path) -> io::Result<Output> {
    Command::new(BIN).arg("verify").arg(archive).output()
}

fn stdout_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn read_entries(archive_path: &Path) -> Result<ZipEntries, Box<dyn std::error::Error>> {
    let file = File::open(archive_path)?;
    let mut archive = ZipArchive::new(file)?;
    let mut entries = Vec::new();

    for index in 0..archive.len() {
        let mut entry = archive.by_index(index)?;
        let name = entry.name().to_owned();
        let mut data = Vec::new();
        entry.read_to_end(&mut data)?;
        entries.push((name, data));
    }

    Ok(entries)
}

fn write_entries(
    archive_path: &Path,
    entries: &[ZipEntry],
) -> Result<(), Box<dyn std::error::Error>> {
    let file = File::create(archive_path)?;
    let mut writer = ZipWriter::new(file);

    for (name, data) in entries {
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        writer.start_file(name.as_str(), options)?;
        writer.write_all(data)?;
    }

    writer.finish()?;
    Ok(())
}

fn read_embedded_manifest(archive_path: &Path) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let file = File::open(archive_path)?;
    let mut archive = ZipArchive::new(file)?;
    let mut entry = archive.by_name(MANIFEST_NAME)?;
    let mut bytes = Vec::new();
    entry.read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn empty_manifest_bytes() -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    Ok(Manifest::from_entries(Vec::new())?.to_bytes()?)
}

fn digest_hex(bytes: &[u8]) -> String {
    Sha256Digest::of_bytes(bytes).to_hex()
}

fn replace_all_bytes(data: &mut [u8], needle: &[u8], replacement: &[u8]) -> usize {
    assert_eq!(needle.len(), replacement.len());

    let mut count = 0;
    let mut index = 0;
    while index + needle.len() <= data.len() {
        if &data[index..index + needle.len()] == needle {
            data[index..index + needle.len()].copy_from_slice(replacement);
            count += 1;
            index += needle.len();
        } else {
            index += 1;
        }
    }
    count
}

#[test]
fn pack_verify_round_trip_with_nested_and_empty_files() -> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDir::new("round-trip")?;
    let input = temp.join("input");
    write_file(&input.join("top.txt"), b"top level\n")?;
    write_file(&input.join("nested/deep/file.txt"), b"nested\n")?;
    write_file(&input.join("empty.bin"), b"")?;

    let archive = temp.join("archive.zip");
    let pack = run_pack(&input, &archive)?;
    assert!(pack.status.success(), "pack failed: {}", stderr_text(&pack));
    assert!(stdout_text(&pack).contains("packed 3 file(s)"));

    let verify = run_verify(&archive)?;
    assert!(
        verify.status.success(),
        "verify failed: {}",
        stderr_text(&verify)
    );
    assert!(stdout_text(&verify).contains("verified:"));

    let manifest_bytes = read_embedded_manifest(&archive)?;
    let manifest = Manifest::from_bytes(&manifest_bytes)?;
    assert_eq!(manifest.version(), 1);

    let paths: Vec<&str> = manifest.files().iter().map(FileEntry::path).collect();
    assert_eq!(paths, vec!["empty.bin", "nested/deep/file.txt", "top.txt"]);

    let expected = [
        ("empty.bin", digest_hex(b"")),
        ("nested/deep/file.txt", digest_hex(b"nested\n")),
        ("top.txt", digest_hex(b"top level\n")),
    ];
    for (entry, (path, digest)) in manifest.files().iter().zip(expected) {
        assert_eq!(entry.path(), path);
        assert_eq!(entry.sha256().to_hex(), digest);
    }

    Ok(())
}

#[test]
fn repeated_packs_produce_identical_manifest_bytes() -> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDir::new("deterministic")?;
    let input = temp.join("input");
    write_file(&input.join("z.txt"), b"last")?;
    write_file(&input.join("a.txt"), b"first")?;
    write_file(&input.join("nested/m.txt"), b"middle")?;

    let first_archive = temp.join("first.zip");
    let second_archive = temp.join("second.zip");

    let first_pack = run_pack(&input, &first_archive)?;
    assert!(
        first_pack.status.success(),
        "first pack failed: {}",
        stderr_text(&first_pack)
    );
    let second_pack = run_pack(&input, &second_archive)?;
    assert!(
        second_pack.status.success(),
        "second pack failed: {}",
        stderr_text(&second_pack)
    );

    let first_manifest = read_embedded_manifest(&first_archive)?;
    let second_manifest = read_embedded_manifest(&second_archive)?;
    assert_eq!(first_manifest, second_manifest);
    assert_eq!(
        Manifest::from_bytes(&first_manifest)?,
        Manifest::from_bytes(&second_manifest)?
    );

    for archive in [&first_archive, &second_archive] {
        let verify = run_verify(archive)?;
        assert!(
            verify.status.success(),
            "verify failed for `{}`: {}",
            archive.display(),
            stderr_text(&verify)
        );
    }

    Ok(())
}

#[test]
fn verify_reports_tampered_file() -> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDir::new("modified")?;
    let input = temp.join("input");
    write_file(&input.join("keep.txt"), b"unchanged")?;
    write_file(&input.join("data.txt"), b"original")?;

    let archive = temp.join("archive.zip");
    let pack = run_pack(&input, &archive)?;
    assert!(pack.status.success(), "pack failed: {}", stderr_text(&pack));

    let mut entries = read_entries(&archive)?;
    let mut tampered = false;
    for (name, data) in &mut entries {
        if name == "data.txt" {
            *data = b"tampered".to_vec();
            tampered = true;
        }
    }
    assert!(tampered, "data.txt entry was not found");
    write_entries(&archive, &entries)?;

    let verify = run_verify(&archive)?;
    assert_eq!(verify.status.code(), Some(1));

    let stdout = stdout_text(&verify);
    assert!(stdout.contains("modified: data.txt"));
    assert!(stdout.contains(&digest_hex(b"original")));
    assert!(stdout.contains(&digest_hex(b"tampered")));
    assert!(!stdout.contains("keep.txt"));

    Ok(())
}

#[test]
fn verify_reports_missing_entry() -> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDir::new("missing")?;
    let input = temp.join("input");
    write_file(&input.join("present.txt"), b"present")?;
    write_file(&input.join("gone.txt"), b"gone")?;

    let archive = temp.join("archive.zip");
    let pack = run_pack(&input, &archive)?;
    assert!(pack.status.success(), "pack failed: {}", stderr_text(&pack));

    let entries = read_entries(&archive)?;
    let filtered: ZipEntries = entries
        .into_iter()
        .filter(|(name, _)| name != "gone.txt")
        .collect();
    write_entries(&archive, &filtered)?;

    let verify = run_verify(&archive)?;
    assert_eq!(verify.status.code(), Some(1));

    let stdout = stdout_text(&verify);
    assert!(stdout.contains("missing: gone.txt"));
    assert!(stdout.contains(&digest_hex(b"gone")));
    assert!(!stdout.contains("modified:"));
    assert!(!stdout.contains("unexpected:"));

    Ok(())
}

#[test]
fn verify_reports_extra_entry() -> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDir::new("extra")?;
    let input = temp.join("input");
    write_file(&input.join("present.txt"), b"present")?;

    let archive = temp.join("archive.zip");
    let pack = run_pack(&input, &archive)?;
    assert!(pack.status.success(), "pack failed: {}", stderr_text(&pack));

    let mut entries = read_entries(&archive)?;
    entries.push(("extra.txt".to_owned(), b"surprise".to_vec()));
    write_entries(&archive, &entries)?;

    let verify = run_verify(&archive)?;
    assert_eq!(verify.status.code(), Some(1));

    let stdout = stdout_text(&verify);
    assert!(stdout.contains("unexpected: extra.txt"));
    assert!(stdout.contains(&digest_hex(b"surprise")));
    assert!(!stdout.contains("modified:"));
    assert!(!stdout.contains("missing:"));

    Ok(())
}

#[test]
fn verify_prints_all_findings_in_path_order() -> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDir::new("all-findings")?;
    let input = temp.join("input");
    write_file(&input.join("a.txt"), b"a")?;
    write_file(&input.join("b.txt"), b"b")?;
    write_file(&input.join("c.txt"), b"c")?;

    let archive = temp.join("archive.zip");
    let pack = run_pack(&input, &archive)?;
    assert!(pack.status.success(), "pack failed: {}", stderr_text(&pack));

    let mut entries = read_entries(&archive)?;
    entries.retain(|(name, _)| name != "a.txt");
    for (name, data) in &mut entries {
        if name == "b.txt" {
            *data = b"changed".to_vec();
        }
    }
    entries.push(("d.txt".to_owned(), b"extra".to_vec()));
    write_entries(&archive, &entries)?;

    let verify = run_verify(&archive)?;
    assert_eq!(verify.status.code(), Some(1));

    let stdout = stdout_text(&verify);
    let missing_index = stdout
        .find("missing: a.txt")
        .ok_or("missing finding was not printed")?;
    let modified_index = stdout
        .find("modified: b.txt")
        .ok_or("modified finding was not printed")?;
    let unexpected_index = stdout
        .find("unexpected: d.txt")
        .ok_or("unexpected finding was not printed")?;
    assert!(missing_index < modified_index);
    assert!(modified_index < unexpected_index);

    Ok(())
}

#[test]
fn verify_rejects_archive_without_manifest() -> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDir::new("missing-manifest")?;
    let archive = temp.join("archive.zip");
    write_entries(&archive, &[("file.txt".to_owned(), b"data".to_vec())])?;

    let verify = run_verify(&archive)?;
    assert_eq!(verify.status.code(), Some(1));
    assert!(stderr_text(&verify).contains("MANIFEST.json"));

    Ok(())
}

#[test]
fn verify_rejects_malformed_manifest() -> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDir::new("malformed-manifest")?;
    let archive = temp.join("archive.zip");
    write_entries(
        &archive,
        &[(MANIFEST_NAME.to_owned(), b"not valid json".to_vec())],
    )?;

    let verify = run_verify(&archive)?;
    assert_eq!(verify.status.code(), Some(1));
    assert!(stderr_text(&verify).contains("invalid manifest"));

    Ok(())
}

#[test]
fn verify_rejects_unsafe_entry_path() -> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDir::new("unsafe-path")?;
    let archive = temp.join("archive.zip");
    let manifest = empty_manifest_bytes()?;
    write_entries(
        &archive,
        &[
            (MANIFEST_NAME.to_owned(), manifest),
            ("../escape.txt".to_owned(), b"evil".to_vec()),
        ],
    )?;

    let verify = run_verify(&archive)?;
    assert_eq!(verify.status.code(), Some(1));
    let stderr = stderr_text(&verify);
    assert!(stderr.contains("invalid archive entry path"));
    assert!(stderr.contains("../escape.txt"));

    Ok(())
}

#[test]
fn verify_rejects_duplicate_entry_paths() -> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDir::new("duplicate-entry")?;
    let archive = temp.join("archive.zip");
    let manifest = empty_manifest_bytes()?;
    write_entries(
        &archive,
        &[
            (MANIFEST_NAME.to_owned(), manifest),
            ("file_a.txt".to_owned(), b"one".to_vec()),
            ("file_b.txt".to_owned(), b"two".to_vec()),
        ],
    )?;

    let mut bytes = fs::read(&archive)?;
    let replacements = replace_all_bytes(&mut bytes, b"file_b.txt", b"file_a.txt");
    assert!(replacements >= 2, "expected local and central headers");
    fs::write(&archive, &bytes)?;

    let verify = run_verify(&archive)?;
    assert_eq!(verify.status.code(), Some(1));
    let stderr = stderr_text(&verify);
    assert!(
        stderr.contains("duplicate entry path"),
        "unexpected stderr: {stderr}; stdout: {}",
        stdout_text(&verify)
    );
    assert!(stderr.contains("file_a.txt"));

    Ok(())
}

#[test]
fn verify_rejects_directory_entry() -> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDir::new("directory-entry")?;
    let archive = temp.join("archive.zip");
    let manifest = empty_manifest_bytes()?;
    write_entries(
        &archive,
        &[
            (MANIFEST_NAME.to_owned(), manifest),
            ("dir/".to_owned(), Vec::new()),
        ],
    )?;

    let verify = run_verify(&archive)?;
    assert_eq!(verify.status.code(), Some(1));
    let stderr = stderr_text(&verify);
    assert!(stderr.contains("directory entry"));
    assert!(stderr.contains("dir/"));

    Ok(())
}

#[test]
fn verify_rejects_non_zip_archive() -> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDir::new("not-zip")?;
    let archive = temp.join("archive.zip");
    fs::write(&archive, b"this is not a zip archive")?;

    let verify = run_verify(&archive)?;
    assert_eq!(verify.status.code(), Some(1));
    let stderr = stderr_text(&verify);
    assert!(stderr.contains("error:"));
    assert!(stderr.contains("archive"));

    Ok(())
}

#[test]
fn verify_rejects_missing_archive_file() -> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDir::new("missing-archive")?;
    let archive = temp.join("does-not-exist.zip");

    let verify = run_verify(&archive)?;
    assert_eq!(verify.status.code(), Some(1));
    let stderr = stderr_text(&verify);
    assert!(stderr.contains("failed to open archive"));
    assert!(stderr.contains("does-not-exist.zip"));

    Ok(())
}

#[test]
fn pack_rejects_output_inside_input_directory() -> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDir::new("output-inside-input")?;
    let input = temp.join("input");
    write_file(&input.join("file.txt"), b"data")?;
    let archive = input.join("archive.zip");

    let pack = run_pack(&input, &archive)?;
    assert_eq!(pack.status.code(), Some(1));
    assert!(stderr_text(&pack).contains("must not be inside input directory"));
    assert!(!archive.exists());

    Ok(())
}

#[test]
fn pack_rejects_reserved_manifest_input() -> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDir::new("reserved-manifest")?;
    let input = temp.join("input");
    write_file(&input.join(MANIFEST_NAME), b"{}")?;
    let archive = temp.join("archive.zip");

    let pack = run_pack(&input, &archive)?;
    assert_eq!(pack.status.code(), Some(1));
    assert!(stderr_text(&pack).contains("reserved manifest path"));
    assert!(!archive.exists());

    Ok(())
}

#[test]
fn pack_rejects_non_directory_input() -> Result<(), Box<dyn std::error::Error>> {
    let temp = TempDir::new("not-directory")?;
    let input_file = temp.join("input.txt");
    write_file(&input_file, b"not a directory")?;
    let archive = temp.join("archive.zip");

    let pack = run_pack(&input_file, &archive)?;
    assert_eq!(pack.status.code(), Some(1));
    assert!(stderr_text(&pack).contains("not a directory"));
    assert!(!archive.exists());

    Ok(())
}
