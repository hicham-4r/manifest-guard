//! Core types, SHA-256 hashing, deterministic manifest serialization, and
//! verification, plus the archive layer used by the CLI.

pub mod archive;

use std::cmp::Ordering;
use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// The manifest format version written and accepted by this crate.
pub const MANIFEST_VERSION: u32 = 1;

/// The number of lowercase hexadecimal characters in a SHA-256 digest.
pub const SHA256_HEX_LENGTH: usize = 64;

/// The reserved root manifest path inside an archive.
pub const MANIFEST_FILE_NAME: &str = "MANIFEST.json";

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// A SHA-256 digest stored as raw bytes.
///
/// Its textual form is always 64 lowercase hexadecimal characters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sha256Digest([u8; 32]);

impl Sha256Digest {
    /// Computes the SHA-256 digest of `bytes`.
    #[must_use]
    pub fn of_bytes(bytes: &[u8]) -> Self {
        let digest = Sha256::digest(bytes);
        let mut raw = [0_u8; 32];
        raw.copy_from_slice(digest.as_slice());
        Self(raw)
    }

    /// Parses a digest from exactly 64 lowercase hexadecimal characters.
    ///
    /// Uppercase letters, non-hexadecimal characters, and other lengths are
    /// rejected.
    pub fn from_hex(value: &str) -> Result<Self, ManifestError> {
        if value.len() != SHA256_HEX_LENGTH {
            return Err(ManifestError::InvalidDigest(value.to_owned()));
        }

        let bytes = value.as_bytes();
        let mut raw = [0_u8; 32];
        for (index, slot) in raw.iter_mut().enumerate() {
            let high_index = index * 2;
            let low_index = high_index + 1;
            let high = bytes
                .get(high_index)
                .copied()
                .and_then(hex_value)
                .ok_or_else(|| ManifestError::InvalidDigest(value.to_owned()))?;
            let low = bytes
                .get(low_index)
                .copied()
                .and_then(hex_value)
                .ok_or_else(|| ManifestError::InvalidDigest(value.to_owned()))?;
            *slot = (high << 4) | low;
        }

        Ok(Self(raw))
    }

    /// Returns the digest as 64 lowercase hexadecimal characters.
    #[must_use]
    pub fn to_hex(&self) -> String {
        let mut output = String::with_capacity(SHA256_HEX_LENGTH);
        for byte in self.0 {
            let high = usize::from(byte >> 4);
            let low = usize::from(byte & 0x0f);
            output.push(char::from(HEX_DIGITS[high]));
            output.push(char::from(HEX_DIGITS[low]));
        }
        output
    }

    /// Returns the raw 32 digest bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.to_hex())
    }
}

/// An incremental SHA-256 hasher for streaming raw file bytes.
pub struct Sha256Hasher {
    inner: Sha256,
}

impl Sha256Hasher {
    /// Creates a new hasher with no bytes processed.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Sha256::new(),
        }
    }

    /// Feeds another chunk of bytes into the hasher.
    pub fn update(&mut self, bytes: &[u8]) {
        self.inner.update(bytes);
    }

    /// Finalizes the hash and returns the digest.
    #[must_use]
    pub fn finalize(self) -> Sha256Digest {
        let digest = self.inner.finalize();
        let mut raw = [0_u8; 32];
        raw.copy_from_slice(digest.as_slice());
        Sha256Digest(raw)
    }
}

impl Default for Sha256Hasher {
    fn default() -> Self {
        Self::new()
    }
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// An error produced while constructing, parsing, or serializing a manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManifestError {
    /// A logical path is not a valid relative `/`-separated path.
    InvalidPath(String),
    /// A digest is not 64 lowercase hexadecimal characters.
    InvalidDigest(String),
    /// The same path appears more than once.
    DuplicatePath(String),
    /// The manifest uses a version other than [`MANIFEST_VERSION`].
    UnsupportedVersion(u32),
    /// The manifest bytes are not valid JSON in the expected shape.
    MalformedJson(String),
    /// Serializing the manifest failed.
    Serialization(String),
}

impl fmt::Display for ManifestError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath(path) => write!(formatter, "invalid manifest path `{path}`"),
            Self::InvalidDigest(digest) => write!(formatter, "invalid SHA-256 digest `{digest}`"),
            Self::DuplicatePath(path) => write!(formatter, "duplicate manifest path `{path}`"),
            Self::UnsupportedVersion(version) => {
                write!(formatter, "unsupported manifest version {version}")
            }
            Self::MalformedJson(message) => {
                write!(formatter, "malformed manifest JSON: {message}")
            }
            Self::Serialization(message) => {
                write!(formatter, "failed to serialize manifest: {message}")
            }
        }
    }
}

impl std::error::Error for ManifestError {}

/// Validates a logical manifest path.
///
/// Paths must be non-empty, relative, `/`-separated, and must not contain
/// empty, `.` or `..` segments, backslashes, NUL bytes, or drive prefixes.
pub fn validate_path(path: &str) -> Result<(), ManifestError> {
    if path.is_empty()
        || path.starts_with('/')
        || path.contains('\\')
        || path.contains('\0')
        || has_drive_prefix(path)
    {
        return Err(ManifestError::InvalidPath(path.to_owned()));
    }

    if path
        .split('/')
        .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    {
        return Err(ManifestError::InvalidPath(path.to_owned()));
    }

    Ok(())
}

fn has_drive_prefix(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// One archived file and its expected SHA-256 digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileEntry {
    path: String,
    sha256: Sha256Digest,
}

impl FileEntry {
    /// Creates a file entry, validating the logical path.
    pub fn new(path: impl Into<String>, sha256: Sha256Digest) -> Result<Self, ManifestError> {
        let path = path.into();
        validate_path(&path)?;
        Ok(Self { path, sha256 })
    }

    /// Hashes `bytes` and creates a file entry for `path`.
    pub fn from_bytes(path: impl Into<String>, bytes: &[u8]) -> Result<Self, ManifestError> {
        let path = path.into();
        validate_path(&path)?;
        Ok(Self {
            path,
            sha256: Sha256Digest::of_bytes(bytes),
        })
    }

    /// Returns the relative, `/`-separated logical path.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Returns the expected SHA-256 digest.
    #[must_use]
    pub fn sha256(&self) -> &Sha256Digest {
        &self.sha256
    }
}

/// A canonical manifest: version 1 with entries sorted by path and unique paths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    version: u32,
    files: Vec<FileEntry>,
}

impl Manifest {
    /// Builds a canonical manifest, sorting entries by path and rejecting
    /// duplicate paths.
    pub fn from_entries(mut entries: Vec<FileEntry>) -> Result<Self, ManifestError> {
        entries.sort_by(|left, right| left.path.cmp(&right.path));

        for pair in entries.windows(2) {
            let first = &pair[0];
            let second = &pair[1];
            if first.path == second.path {
                return Err(ManifestError::DuplicatePath(first.path.clone()));
            }
        }

        Ok(Self {
            version: MANIFEST_VERSION,
            files: entries,
        })
    }

    /// Parses and validates manifest bytes.
    ///
    /// Malformed JSON, unknown fields, unsupported versions, invalid paths,
    /// invalid digests, and duplicate paths are all rejected. Entries are
    /// canonicalized into path order even if the input order differs.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ManifestError> {
        let raw: RawManifest = serde_json::from_slice(bytes)
            .map_err(|error| ManifestError::MalformedJson(error.to_string()))?;

        if raw.version != MANIFEST_VERSION {
            return Err(ManifestError::UnsupportedVersion(raw.version));
        }

        let mut entries = Vec::with_capacity(raw.files.len());
        for raw_entry in raw.files {
            let sha256 = Sha256Digest::from_hex(&raw_entry.sha256)?;
            entries.push(FileEntry::new(raw_entry.path, sha256)?);
        }

        Self::from_entries(entries)
    }

    /// Serializes the manifest to deterministic UTF-8 JSON bytes.
    ///
    /// The output has a fixed field order, entries sorted by path, two-space
    /// indentation, and a trailing newline.
    pub fn to_bytes(&self) -> Result<Vec<u8>, ManifestError> {
        let output = SerializedManifest {
            version: self.version,
            files: self
                .files
                .iter()
                .map(|entry| SerializedFileEntry {
                    path: &entry.path,
                    sha256: entry.sha256.to_hex(),
                })
                .collect(),
        };

        let mut bytes = serde_json::to_vec_pretty(&output)
            .map_err(|error| ManifestError::Serialization(error.to_string()))?;
        bytes.push(b'\n');
        Ok(bytes)
    }

    /// Returns the manifest format version.
    #[must_use]
    pub fn version(&self) -> u32 {
        self.version
    }

    /// Returns all entries in stable path sort order.
    #[must_use]
    pub fn files(&self) -> &[FileEntry] {
        &self.files
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawManifest {
    version: u32,
    files: Vec<RawFileEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFileEntry {
    path: String,
    sha256: String,
}

#[derive(Serialize)]
struct SerializedManifest<'a> {
    version: u32,
    files: Vec<SerializedFileEntry<'a>>,
}

#[derive(Serialize)]
struct SerializedFileEntry<'a> {
    path: &'a str,
    sha256: String,
}

/// One difference between a manifest and observed files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerificationIssue {
    /// A path exists in both sets with different digests.
    Modified {
        /// The shared logical path.
        path: String,
        /// The digest recorded in the manifest.
        expected: Sha256Digest,
        /// The digest observed for the file.
        actual: Sha256Digest,
    },
    /// A path exists in the observed files but not in the manifest.
    Unexpected {
        /// The unexpected logical path.
        path: String,
        /// The digest observed for the file.
        actual: Sha256Digest,
    },
    /// A path exists in the manifest but not in the observed files.
    Missing {
        /// The absent logical path.
        path: String,
        /// The digest recorded in the manifest.
        expected: Sha256Digest,
    },
}

impl VerificationIssue {
    /// Returns the logical path this issue refers to.
    #[must_use]
    pub fn path(&self) -> &str {
        match self {
            Self::Modified { path, .. }
            | Self::Unexpected { path, .. }
            | Self::Missing { path, .. } => path,
        }
    }
}

/// A verification report containing all findings sorted by path.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerificationReport {
    issues: Vec<VerificationIssue>,
}

impl VerificationReport {
    /// Returns `true` when there are no findings.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.issues.is_empty()
    }

    /// Returns all findings in stable path sort order.
    #[must_use]
    pub fn issues(&self) -> &[VerificationIssue] {
        &self.issues
    }
}

/// An error produced while verifying observed files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerificationError {
    /// The observed files contain the same path more than once.
    DuplicatePath(String),
}

impl fmt::Display for VerificationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicatePath(path) => write!(formatter, "duplicate observed path `{path}`"),
        }
    }
}

impl std::error::Error for VerificationError {}

/// Compares expected manifest entries with observed file entries by path.
///
/// Findings are returned in stable path sort order. Duplicate observed paths
/// are rejected rather than silently resolved.
pub fn verify(
    manifest: &Manifest,
    observed: &[FileEntry],
) -> Result<VerificationReport, VerificationError> {
    let mut observed_sorted: Vec<&FileEntry> = observed.iter().collect();
    observed_sorted.sort_by(|left, right| left.path.cmp(&right.path));

    for pair in observed_sorted.windows(2) {
        let first = pair[0];
        let second = pair[1];
        if first.path == second.path {
            return Err(VerificationError::DuplicatePath(first.path.clone()));
        }
    }

    let expected_files = manifest.files();
    let mut expected_index = 0_usize;
    let mut observed_index = 0_usize;
    let mut issues = Vec::new();

    while let (Some(expected), Some(actual)) = (
        expected_files.get(expected_index),
        observed_sorted.get(observed_index),
    ) {
        let actual = *actual;
        match expected.path.cmp(&actual.path) {
            Ordering::Equal => {
                if expected.sha256 != actual.sha256 {
                    issues.push(VerificationIssue::Modified {
                        path: expected.path.clone(),
                        expected: expected.sha256,
                        actual: actual.sha256,
                    });
                }
                expected_index += 1;
                observed_index += 1;
            }
            Ordering::Less => {
                issues.push(VerificationIssue::Missing {
                    path: expected.path.clone(),
                    expected: expected.sha256,
                });
                expected_index += 1;
            }
            Ordering::Greater => {
                issues.push(VerificationIssue::Unexpected {
                    path: actual.path.clone(),
                    actual: actual.sha256,
                });
                observed_index += 1;
            }
        }
    }

    while let Some(expected) = expected_files.get(expected_index) {
        issues.push(VerificationIssue::Missing {
            path: expected.path.clone(),
            expected: expected.sha256,
        });
        expected_index += 1;
    }

    while let Some(actual) = observed_sorted.get(observed_index) {
        issues.push(VerificationIssue::Unexpected {
            path: actual.path.clone(),
            actual: actual.sha256,
        });
        observed_index += 1;
    }

    Ok(VerificationReport { issues })
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST_ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const DIGEST_EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const DIGEST_LONG: &str = "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1";
    const DIGEST_ONE: &str = "0000000000000000000000000000000000000000000000000000000000000001";
    const DIGEST_TWO: &str = "0000000000000000000000000000000000000000000000000000000000000002";
    const DIGEST_THREE: &str = "0000000000000000000000000000000000000000000000000000000000000003";

    fn entry(path: &str, digest: &str) -> Result<FileEntry, ManifestError> {
        FileEntry::new(path, Sha256Digest::from_hex(digest)?)
    }

    fn manifest(entries: &[(&str, &str)]) -> Result<Manifest, ManifestError> {
        let mut built = Vec::with_capacity(entries.len());
        for (path, digest) in entries {
            built.push(entry(path, digest)?);
        }
        Manifest::from_entries(built)
    }

    #[test]
    fn known_sha256_vectors() -> Result<(), Box<dyn std::error::Error>> {
        let empty = Sha256Digest::of_bytes(b"");
        assert_eq!(empty.to_hex(), DIGEST_EMPTY);
        assert_eq!(empty.to_string(), DIGEST_EMPTY);

        let abc = Sha256Digest::of_bytes(b"abc");
        assert_eq!(abc.to_hex(), DIGEST_ABC);
        assert_eq!(abc.as_bytes().len(), 32);
        assert_eq!(Sha256Digest::from_hex(DIGEST_ABC)?, abc);

        let mut hasher = Sha256Hasher::new();
        hasher.update(b"a");
        hasher.update(b"bc");
        assert_eq!(hasher.finalize(), abc);

        let long =
            Sha256Digest::of_bytes(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq");
        assert_eq!(long.to_hex(), DIGEST_LONG);

        Ok(())
    }

    #[test]
    fn manifest_serialization_is_deterministic_across_input_orders(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let a = entry("a.txt", DIGEST_ONE)?;
        let b = entry("dir/b.txt", DIGEST_TWO)?;
        let c = entry("z.txt", DIGEST_THREE)?;

        let forward = Manifest::from_entries(vec![a.clone(), b.clone(), c.clone()])?;
        let shuffled = Manifest::from_entries(vec![c, a, b])?;

        assert_eq!(forward, shuffled);
        assert_eq!(forward.files().len(), 3);
        let paths: Vec<&str> = forward.files().iter().map(FileEntry::path).collect();
        assert_eq!(paths, vec!["a.txt", "dir/b.txt", "z.txt"]);

        let forward_bytes = forward.to_bytes()?;
        let shuffled_bytes = shuffled.to_bytes()?;
        assert_eq!(forward_bytes, shuffled_bytes);

        let text = std::str::from_utf8(&forward_bytes)?;
        assert!(text.starts_with("{\n  \"version\": 1,\n  \"files\": [\n"));
        assert!(text.ends_with("]\n}\n"));

        let parsed = Manifest::from_bytes(&forward_bytes)?;
        assert_eq!(parsed, forward);
        assert_eq!(parsed.to_bytes()?, forward_bytes);

        Ok(())
    }

    #[test]
    fn empty_inputs_are_clean_and_round_trip() -> Result<(), Box<dyn std::error::Error>> {
        let manifest = Manifest::from_entries(Vec::new())?;
        let bytes = manifest.to_bytes()?;
        assert_eq!(
            bytes.as_slice(),
            b"{\n  \"version\": 1,\n  \"files\": []\n}\n"
        );

        let parsed = Manifest::from_bytes(&bytes)?;
        assert_eq!(parsed, manifest);
        assert_eq!(parsed.version(), MANIFEST_VERSION);
        assert!(parsed.files().is_empty());

        let report = verify(&manifest, &[])?;
        assert!(report.is_clean());
        assert!(report.issues().is_empty());

        Ok(())
    }

    #[test]
    fn file_entry_from_bytes_hashes_raw_bytes() -> Result<(), Box<dyn std::error::Error>> {
        let entry = FileEntry::from_bytes("dir/example.bin", b"abc")?;
        assert_eq!(entry.path(), "dir/example.bin");
        assert_eq!(entry.sha256().to_hex(), DIGEST_ABC);
        Ok(())
    }

    #[test]
    fn malformed_manifest_json_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
        let malformed: &[&[u8]] = &[
            b"not json",
            b"[]",
            b"{\"version\":1}",
            b"{\"version\":1,\"files\":[],\"extra\":true}",
            b"{\"version\":1,\"version\":1,\"files\":[]}",
            b"{\"version\":1,\"files\":[{\"path\":\"a.txt\",\"sha256\":\"",
        ];
        for bytes in malformed {
            let error = Manifest::from_bytes(bytes)
                .err()
                .ok_or("expected malformed JSON to be rejected")?;
            assert!(
                matches!(error, ManifestError::MalformedJson(_)),
                "unexpected error: {error}"
            );
        }

        Ok(())
    }

    #[test]
    fn unsupported_manifest_versions_are_rejected() -> Result<(), Box<dyn std::error::Error>> {
        let error = Manifest::from_bytes(b"{\"version\":2,\"files\":[]}")
            .err()
            .ok_or("expected unsupported version to be rejected")?;
        assert_eq!(error, ManifestError::UnsupportedVersion(2));
        Ok(())
    }

    #[test]
    fn invalid_digests_are_rejected() -> Result<(), Box<dyn std::error::Error>> {
        let uppercase = DIGEST_ABC.to_uppercase();
        let short = &DIGEST_ABC[..63];
        let non_hex = format!("{}g", &DIGEST_ABC[..63]);

        for value in [uppercase.as_str(), short, non_hex.as_str()] {
            let error = Sha256Digest::from_hex(value)
                .err()
                .ok_or("expected invalid digest to be rejected")?;
            assert_eq!(error, ManifestError::InvalidDigest(value.to_owned()));
        }

        Ok(())
    }

    #[test]
    fn invalid_manifest_paths_are_rejected() -> Result<(), Box<dyn std::error::Error>> {
        let digest = Sha256Digest::from_hex(DIGEST_ONE)?;
        for path in [
            "",
            "/absolute.txt",
            "dir\\file.txt",
            "dir/",
            "dir//file.txt",
            ".",
            "..",
            "../escape.txt",
            "dir/../escape.txt",
            "nul\0byte",
            "C:/drive.txt",
        ] {
            let error = FileEntry::new(path, digest)
                .err()
                .ok_or("expected invalid path to be rejected")?;
            assert_eq!(error, ManifestError::InvalidPath(path.to_owned()));
        }

        assert!(FileEntry::new("dir/file.txt", digest).is_ok());
        assert!(FileEntry::new("dir/..hidden", digest).is_ok());
        assert!(FileEntry::new("dir/a..b", digest).is_ok());

        Ok(())
    }

    #[test]
    fn duplicate_paths_are_rejected() -> Result<(), Box<dyn std::error::Error>> {
        let duplicate_entries = vec![
            entry("dup.txt", DIGEST_ONE)?,
            entry("other.txt", DIGEST_TWO)?,
            entry("dup.txt", DIGEST_THREE)?,
        ];
        let error = Manifest::from_entries(duplicate_entries)
            .err()
            .ok_or("expected duplicate manifest path to be rejected")?;
        assert_eq!(error, ManifestError::DuplicatePath("dup.txt".to_owned()));

        let duplicate_json = br#"{
            "version": 1,
            "files": [
                {"path": "dup.txt", "sha256": "0000000000000000000000000000000000000000000000000000000000000001"},
                {"path": "dup.txt", "sha256": "0000000000000000000000000000000000000000000000000000000000000002"}
            ]
        }"#;
        let error = Manifest::from_bytes(duplicate_json)
            .err()
            .ok_or("expected duplicate JSON path to be rejected")?;
        assert_eq!(error, ManifestError::DuplicatePath("dup.txt".to_owned()));

        Ok(())
    }

    #[test]
    fn verification_reports_clean_match() -> Result<(), Box<dyn std::error::Error>> {
        let expected = manifest(&[("a.txt", DIGEST_ONE), ("dir/b.txt", DIGEST_TWO)])?;
        let observed = vec![entry("dir/b.txt", DIGEST_TWO)?, entry("a.txt", DIGEST_ONE)?];

        let report = verify(&expected, &observed)?;
        assert!(report.is_clean());
        assert!(report.issues().is_empty());

        Ok(())
    }

    #[test]
    fn verification_reports_modified_file() -> Result<(), Box<dyn std::error::Error>> {
        let expected = manifest(&[("a.txt", DIGEST_ONE)])?;
        let observed = vec![entry("a.txt", DIGEST_TWO)?];

        let report = verify(&expected, &observed)?;
        assert!(!report.is_clean());
        assert_eq!(
            report.issues(),
            &[VerificationIssue::Modified {
                path: "a.txt".to_owned(),
                expected: Sha256Digest::from_hex(DIGEST_ONE)?,
                actual: Sha256Digest::from_hex(DIGEST_TWO)?,
            }]
        );

        Ok(())
    }

    #[test]
    fn verification_reports_unexpected_file() -> Result<(), Box<dyn std::error::Error>> {
        let expected = manifest(&[("a.txt", DIGEST_ONE)])?;
        let observed = vec![entry("a.txt", DIGEST_ONE)?, entry("extra.txt", DIGEST_TWO)?];

        let report = verify(&expected, &observed)?;
        assert!(!report.is_clean());
        assert_eq!(
            report.issues(),
            &[VerificationIssue::Unexpected {
                path: "extra.txt".to_owned(),
                actual: Sha256Digest::from_hex(DIGEST_TWO)?,
            }]
        );

        Ok(())
    }

    #[test]
    fn verification_reports_missing_file() -> Result<(), Box<dyn std::error::Error>> {
        let expected = manifest(&[("a.txt", DIGEST_ONE), ("missing.txt", DIGEST_TWO)])?;
        let observed = vec![entry("a.txt", DIGEST_ONE)?];

        let report = verify(&expected, &observed)?;
        assert!(!report.is_clean());
        assert_eq!(
            report.issues(),
            &[VerificationIssue::Missing {
                path: "missing.txt".to_owned(),
                expected: Sha256Digest::from_hex(DIGEST_TWO)?,
            }]
        );

        Ok(())
    }

    #[test]
    fn verification_orders_all_findings_by_path() -> Result<(), Box<dyn std::error::Error>> {
        let expected = manifest(&[
            ("a.txt", DIGEST_ONE),
            ("c.txt", DIGEST_ONE),
            ("e.txt", DIGEST_ONE),
        ])?;
        let observed = vec![
            entry("d.txt", DIGEST_TWO)?,
            entry("c.txt", DIGEST_TWO)?,
            entry("b.txt", DIGEST_TWO)?,
        ];

        let report = verify(&expected, &observed)?;
        assert_eq!(
            report.issues(),
            &[
                VerificationIssue::Missing {
                    path: "a.txt".to_owned(),
                    expected: Sha256Digest::from_hex(DIGEST_ONE)?,
                },
                VerificationIssue::Unexpected {
                    path: "b.txt".to_owned(),
                    actual: Sha256Digest::from_hex(DIGEST_TWO)?,
                },
                VerificationIssue::Modified {
                    path: "c.txt".to_owned(),
                    expected: Sha256Digest::from_hex(DIGEST_ONE)?,
                    actual: Sha256Digest::from_hex(DIGEST_TWO)?,
                },
                VerificationIssue::Unexpected {
                    path: "d.txt".to_owned(),
                    actual: Sha256Digest::from_hex(DIGEST_TWO)?,
                },
                VerificationIssue::Missing {
                    path: "e.txt".to_owned(),
                    expected: Sha256Digest::from_hex(DIGEST_ONE)?,
                },
            ]
        );
        let paths: Vec<&str> = report
            .issues()
            .iter()
            .map(VerificationIssue::path)
            .collect();
        assert_eq!(paths, vec!["a.txt", "b.txt", "c.txt", "d.txt", "e.txt"]);

        Ok(())
    }

    #[test]
    fn verification_rejects_duplicate_observed_paths() -> Result<(), Box<dyn std::error::Error>> {
        let expected = manifest(&[("dup.txt", DIGEST_ONE)])?;
        let observed = vec![entry("dup.txt", DIGEST_ONE)?, entry("dup.txt", DIGEST_TWO)?];

        let error = verify(&expected, &observed)
            .err()
            .ok_or("expected duplicate observed path to be rejected")?;
        assert_eq!(
            error,
            VerificationError::DuplicatePath("dup.txt".to_owned())
        );

        Ok(())
    }
}
