//! ZIP archive packing and verification.
//!
//! This layer handles filesystem traversal, ZIP reading and writing, and
//! logical path translation. Hashing, manifest serialization, and comparison
//! remain in the core types in the crate root.

use std::collections::HashSet;
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

use zip::result::ZipError;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::{
    validate_path, verify, FileEntry, Manifest, ManifestError, Sha256Hasher, VerificationError,
    VerificationReport, MANIFEST_FILE_NAME,
};

const BUFFER_SIZE: usize = 64 * 1024;

/// Summary of a completed pack operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PackSummary {
    file_count: usize,
}

impl PackSummary {
    /// Returns the number of input files included in the archive.
    #[must_use]
    pub fn file_count(&self) -> usize {
        self.file_count
    }
}

/// An error produced while packing or verifying an archive.
#[derive(Debug)]
pub enum ArchiveError {
    /// A filesystem operation failed.
    Io {
        /// The operation that failed.
        action: &'static str,
        /// The related path.
        path: PathBuf,
        /// The underlying I/O error.
        source: io::Error,
    },
    /// A ZIP operation failed.
    Zip {
        /// The operation that failed.
        action: &'static str,
        /// The related archive path.
        path: PathBuf,
        /// The underlying ZIP error.
        source: ZipError,
    },
    /// The pack input path exists but is not a directory.
    NotADirectory(PathBuf),
    /// An input entry is a symlink or another unsupported file type.
    UnsupportedEntry(PathBuf),
    /// A filesystem path cannot be represented as UTF-8.
    NonUtf8Path(PathBuf),
    /// A root `MANIFEST.json` input file conflicts with the generated manifest.
    ReservedPath(String),
    /// The output archive path is inside the input directory.
    OutputInsideInput {
        /// The canonical input directory.
        input: PathBuf,
        /// The resolved output archive path.
        output: PathBuf,
    },
    /// A translated input path or ZIP entry path is not a valid logical path.
    InvalidEntryPath {
        /// The rejected logical path.
        path: String,
        /// The core path validation error.
        source: ManifestError,
    },
    /// The embedded manifest is invalid.
    InvalidManifest(ManifestError),
    /// The archive does not contain a root `MANIFEST.json`.
    MissingManifest,
    /// The archive contains a directory entry, which is not part of this format.
    DirectoryEntry(String),
    /// The archive contains two entries with the same path.
    DuplicateEntryPath(String),
    /// Multiple archive entries resolve to the same decoded path.
    AmbiguousEntryPaths,
    /// Core verification rejected the observed entries.
    Verification(VerificationError),
}

impl fmt::Display for ArchiveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io {
                action,
                path,
                source,
            } => write!(
                formatter,
                "failed to {action} `{}`: {source}",
                path.display()
            ),
            Self::Zip {
                action,
                path,
                source,
            } => write!(
                formatter,
                "failed to {action} archive `{}`: {source}",
                path.display()
            ),
            Self::NotADirectory(path) => {
                write!(
                    formatter,
                    "input path is not a directory: `{}`",
                    path.display()
                )
            }
            Self::UnsupportedEntry(path) => {
                write!(
                    formatter,
                    "unsupported directory entry: `{}`",
                    path.display()
                )
            }
            Self::NonUtf8Path(path) => {
                write!(formatter, "path is not valid UTF-8: `{}`", path.display())
            }
            Self::ReservedPath(path) => {
                write!(
                    formatter,
                    "input path conflicts with reserved manifest path `{path}`"
                )
            }
            Self::OutputInsideInput { input, output } => write!(
                formatter,
                "output path `{}` must not be inside input directory `{}`",
                output.display(),
                input.display()
            ),
            Self::InvalidEntryPath { path, source } => {
                write!(formatter, "invalid archive entry path `{path}`: {source}")
            }
            Self::InvalidManifest(source) => write!(formatter, "invalid manifest: {source}"),
            Self::MissingManifest => {
                write!(formatter, "archive is missing root `{MANIFEST_FILE_NAME}`")
            }
            Self::DirectoryEntry(path) => {
                write!(
                    formatter,
                    "archive contains unsupported directory entry `{path}`"
                )
            }
            Self::DuplicateEntryPath(path) => {
                write!(formatter, "archive contains duplicate entry path `{path}`")
            }
            Self::AmbiguousEntryPaths => {
                write!(
                    formatter,
                    "archive contains duplicate entry paths that resolve to the same name"
                )
            }
            Self::Verification(source) => write!(formatter, "verification failed: {source}"),
        }
    }
}

impl std::error::Error for ArchiveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Zip { source, .. } => Some(source),
            Self::InvalidEntryPath { source, .. } => Some(source),
            Self::InvalidManifest(source) => Some(source),
            Self::Verification(source) => Some(source),
            Self::NotADirectory(_)
            | Self::UnsupportedEntry(_)
            | Self::NonUtf8Path(_)
            | Self::ReservedPath(_)
            | Self::OutputInsideInput { .. }
            | Self::MissingManifest
            | Self::DirectoryEntry(_)
            | Self::DuplicateEntryPath(_)
            | Self::AmbiguousEntryPaths => None,
        }
    }
}

#[derive(Debug)]
struct CollectedFile {
    logical_path: String,
    source_path: PathBuf,
}

/// Packs `input_dir` into `output_zip` with a root `MANIFEST.json`.
///
/// Input files are written using deflate compression and hashed from the exact
/// bytes sent to the ZIP writer. Symlinks and other special entries are
/// rejected, the root `MANIFEST.json` input path is reserved, and an output
/// path inside the input directory is rejected.
pub fn pack_directory(input_dir: &Path, output_zip: &Path) -> Result<PackSummary, ArchiveError> {
    let metadata = fs::symlink_metadata(input_dir).map_err(|source| ArchiveError::Io {
        action: "inspect input directory",
        path: input_dir.to_path_buf(),
        source,
    })?;
    if metadata.file_type().is_symlink() {
        return Err(ArchiveError::UnsupportedEntry(input_dir.to_path_buf()));
    }
    if !metadata.is_dir() {
        return Err(ArchiveError::NotADirectory(input_dir.to_path_buf()));
    }

    let canonical_input = fs::canonicalize(input_dir).map_err(|source| ArchiveError::Io {
        action: "resolve input directory",
        path: input_dir.to_path_buf(),
        source,
    })?;
    let resolved_output = resolve_for_containment(output_zip)?;
    if resolved_output.starts_with(&canonical_input) {
        return Err(ArchiveError::OutputInsideInput {
            input: canonical_input,
            output: resolved_output,
        });
    }

    let mut files = Vec::new();
    let relative_root = PathBuf::new();
    collect_files(input_dir, &relative_root, &mut files)?;
    files.sort_by(|left, right| left.logical_path.cmp(&right.logical_path));

    for pair in files.windows(2) {
        if let [first, second] = pair {
            if first.logical_path == second.logical_path {
                return Err(ArchiveError::DuplicateEntryPath(first.logical_path.clone()));
            }
        }
    }

    let file_count = files.len();
    let output_file = File::create(output_zip).map_err(|source| ArchiveError::Io {
        action: "create archive",
        path: output_zip.to_path_buf(),
        source,
    })?;

    match write_archive(output_file, output_zip, &files) {
        Ok(()) => Ok(PackSummary { file_count }),
        Err(error) => {
            let _ = fs::remove_file(output_zip);
            Err(error)
        }
    }
}

fn collect_files(
    directory: &Path,
    relative_directory: &Path,
    files: &mut Vec<CollectedFile>,
) -> Result<(), ArchiveError> {
    let read_dir = fs::read_dir(directory).map_err(|source| ArchiveError::Io {
        action: "read directory",
        path: directory.to_path_buf(),
        source,
    })?;

    let mut entries = Vec::new();
    for entry in read_dir {
        let entry = entry.map_err(|source| ArchiveError::Io {
            action: "read directory entry",
            path: directory.to_path_buf(),
            source,
        })?;
        entries.push(entry);
    }
    entries.sort_by_key(fs::DirEntry::file_name);

    for entry in entries {
        let path = entry.path();
        let relative_path = relative_directory.join(entry.file_name());
        let file_type = entry.file_type().map_err(|source| ArchiveError::Io {
            action: "inspect directory entry",
            path: path.clone(),
            source,
        })?;

        if file_type.is_symlink() {
            return Err(ArchiveError::UnsupportedEntry(path));
        }

        if file_type.is_dir() {
            collect_files(&path, &relative_path, files)?;
        } else if file_type.is_file() {
            let logical_path = logical_path_from_relative(&relative_path)?;
            if logical_path == MANIFEST_FILE_NAME {
                return Err(ArchiveError::ReservedPath(logical_path));
            }
            validate_path(&logical_path).map_err(|source| ArchiveError::InvalidEntryPath {
                path: logical_path.clone(),
                source,
            })?;
            files.push(CollectedFile {
                logical_path,
                source_path: path,
            });
        } else {
            return Err(ArchiveError::UnsupportedEntry(path));
        }
    }

    Ok(())
}

fn logical_path_from_relative(relative: &Path) -> Result<String, ArchiveError> {
    let mut segments = Vec::new();
    for component in relative.components() {
        match component {
            Component::Normal(segment) => {
                let text = segment
                    .to_str()
                    .ok_or_else(|| ArchiveError::NonUtf8Path(relative.to_path_buf()))?;
                segments.push(text);
            }
            _ => return Err(ArchiveError::UnsupportedEntry(relative.to_path_buf())),
        }
    }
    Ok(segments.join("/"))
}

fn write_archive(
    output_file: File,
    output_zip: &Path,
    files: &[CollectedFile],
) -> Result<(), ArchiveError> {
    let mut writer = ZipWriter::new(output_file);
    let mut manifest_entries = Vec::with_capacity(files.len());

    for file in files {
        let mut source_file = File::open(&file.source_path).map_err(|source| ArchiveError::Io {
            action: "open input file",
            path: file.source_path.clone(),
            source,
        })?;
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        writer
            .start_file(file.logical_path.as_str(), options)
            .map_err(|source| ArchiveError::Zip {
                action: "start entry in",
                path: output_zip.to_path_buf(),
                source,
            })?;

        let mut hasher = Sha256Hasher::new();
        let mut buffer = [0_u8; BUFFER_SIZE];
        loop {
            let read = source_file
                .read(&mut buffer)
                .map_err(|source| ArchiveError::Io {
                    action: "read input file",
                    path: file.source_path.clone(),
                    source,
                })?;
            if read == 0 {
                break;
            }
            let chunk = &buffer[..read];
            hasher.update(chunk);
            writer.write_all(chunk).map_err(|source| ArchiveError::Io {
                action: "write archive",
                path: output_zip.to_path_buf(),
                source,
            })?;
        }

        let entry =
            FileEntry::new(file.logical_path.clone(), hasher.finalize()).map_err(|source| {
                ArchiveError::InvalidEntryPath {
                    path: file.logical_path.clone(),
                    source,
                }
            })?;
        manifest_entries.push(entry);
    }

    let manifest =
        Manifest::from_entries(manifest_entries).map_err(ArchiveError::InvalidManifest)?;
    let manifest_bytes = manifest.to_bytes().map_err(ArchiveError::InvalidManifest)?;

    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    writer
        .start_file(MANIFEST_FILE_NAME, options)
        .map_err(|source| ArchiveError::Zip {
            action: "start manifest entry in",
            path: output_zip.to_path_buf(),
            source,
        })?;
    writer
        .write_all(&manifest_bytes)
        .map_err(|source| ArchiveError::Io {
            action: "write archive",
            path: output_zip.to_path_buf(),
            source,
        })?;

    writer.finish().map_err(|source| ArchiveError::Zip {
        action: "finish",
        path: output_zip.to_path_buf(),
        source,
    })?;
    Ok(())
}

/// Reads `archive_path` without extracting it to disk and verifies its entries
/// against the embedded root `MANIFEST.json`.
///
/// The archive must contain exactly one root `MANIFEST.json`, all entry paths
/// must be safe logical paths, and duplicate entry paths are rejected.
pub fn verify_archive(archive_path: &Path) -> Result<VerificationReport, ArchiveError> {
    let archive_file = File::open(archive_path).map_err(|source| ArchiveError::Io {
        action: "open archive",
        path: archive_path.to_path_buf(),
        source,
    })?;
    let raw_names = scan_central_directory(archive_path)?;
    let mut archive = ZipArchive::new(archive_file).map_err(|source| ArchiveError::Zip {
        action: "read",
        path: archive_path.to_path_buf(),
        source,
    })?;

    if let Some(names) = raw_names {
        let mut seen_raw_names: HashSet<&[u8]> = HashSet::new();
        for name in &names {
            if !seen_raw_names.insert(name.as_slice()) {
                return Err(ArchiveError::DuplicateEntryPath(
                    String::from_utf8_lossy(name).into_owned(),
                ));
            }
        }
        if names.len() != archive.len() {
            return Err(ArchiveError::AmbiguousEntryPaths);
        }
    }

    let mut seen_paths = HashSet::new();
    let mut observed = Vec::new();
    let mut manifest_bytes: Option<Vec<u8>> = None;

    for index in 0..archive.len() {
        let mut entry = archive
            .by_index(index)
            .map_err(|source| ArchiveError::Zip {
                action: "read entry from",
                path: archive_path.to_path_buf(),
                source,
            })?;
        let name = entry.name().to_owned();

        if !seen_paths.insert(name.clone()) {
            return Err(ArchiveError::DuplicateEntryPath(name));
        }
        if entry.is_dir() {
            return Err(ArchiveError::DirectoryEntry(name));
        }
        validate_path(&name).map_err(|source| ArchiveError::InvalidEntryPath {
            path: name.clone(),
            source,
        })?;

        if name == MANIFEST_FILE_NAME {
            let mut bytes = Vec::new();
            entry
                .read_to_end(&mut bytes)
                .map_err(|source| ArchiveError::Io {
                    action: "read manifest entry from",
                    path: archive_path.to_path_buf(),
                    source,
                })?;
            manifest_bytes = Some(bytes);
        } else {
            let mut hasher = Sha256Hasher::new();
            let mut buffer = [0_u8; BUFFER_SIZE];
            loop {
                let read = entry.read(&mut buffer).map_err(|source| ArchiveError::Io {
                    action: "read entry from",
                    path: archive_path.to_path_buf(),
                    source,
                })?;
                if read == 0 {
                    break;
                }
                hasher.update(&buffer[..read]);
            }
            let file_entry = FileEntry::new(name.clone(), hasher.finalize())
                .map_err(|source| ArchiveError::InvalidEntryPath { path: name, source })?;
            observed.push(file_entry);
        }
    }

    let manifest_bytes = manifest_bytes.ok_or(ArchiveError::MissingManifest)?;
    let manifest = Manifest::from_bytes(&manifest_bytes).map_err(ArchiveError::InvalidManifest)?;
    verify(&manifest, &observed).map_err(ArchiveError::Verification)
}

fn scan_central_directory(archive_path: &Path) -> Result<Option<Vec<Vec<u8>>>, ArchiveError> {
    let mut file = File::open(archive_path).map_err(|source| ArchiveError::Io {
        action: "open archive",
        path: archive_path.to_path_buf(),
        source,
    })?;
    let file_length = file
        .metadata()
        .map_err(|source| ArchiveError::Io {
            action: "inspect archive",
            path: archive_path.to_path_buf(),
            source,
        })?
        .len();

    if file_length < 22 {
        return Ok(None);
    }

    let tail_length = std::cmp::min(file_length, 22 + 65_535);
    let tail_start = file_length - tail_length;
    let mut tail = vec![0_u8; tail_length as usize];
    file.seek(SeekFrom::Start(tail_start))
        .map_err(|source| ArchiveError::Io {
            action: "scan archive central directory",
            path: archive_path.to_path_buf(),
            source,
        })?;
    file.read_exact(&mut tail)
        .map_err(|source| ArchiveError::Io {
            action: "scan archive central directory",
            path: archive_path.to_path_buf(),
            source,
        })?;

    let Some(eocd_position) = find_end_of_central_directory(&tail) else {
        return Ok(None);
    };
    let Some(entry_count) = read_u16_le(&tail, eocd_position + 10) else {
        return Ok(None);
    };
    let Some(directory_size) = read_u32_le(&tail, eocd_position + 12) else {
        return Ok(None);
    };
    let Some(directory_offset) = read_u32_le(&tail, eocd_position + 16) else {
        return Ok(None);
    };

    if entry_count == u16::MAX || directory_size == u32::MAX || directory_offset == u32::MAX {
        return Ok(None);
    }

    let directory_size = u64::from(directory_size);
    let directory_offset = u64::from(directory_offset);
    let Some(directory_end) = directory_offset.checked_add(directory_size) else {
        return Ok(None);
    };
    if directory_end > file_length {
        return Ok(None);
    }
    let Ok(directory_size) = usize::try_from(directory_size) else {
        return Ok(None);
    };

    let mut directory = vec![0_u8; directory_size];
    file.seek(SeekFrom::Start(directory_offset))
        .map_err(|source| ArchiveError::Io {
            action: "scan archive central directory",
            path: archive_path.to_path_buf(),
            source,
        })?;
    file.read_exact(&mut directory)
        .map_err(|source| ArchiveError::Io {
            action: "scan archive central directory",
            path: archive_path.to_path_buf(),
            source,
        })?;

    let mut names = Vec::with_capacity(usize::from(entry_count));
    let mut position = 0_usize;

    for _ in 0..entry_count {
        let Some(header_end) = position.checked_add(46) else {
            return Ok(None);
        };
        let Some(header) = directory.get(position..header_end) else {
            return Ok(None);
        };
        if header.get(..4) != Some(&b"PK\x01\x02"[..]) {
            return Ok(None);
        }

        let Some(name_length) = read_u16_le(header, 28).map(usize::from) else {
            return Ok(None);
        };
        let Some(extra_length) = read_u16_le(header, 30).map(usize::from) else {
            return Ok(None);
        };
        let Some(comment_length) = read_u16_le(header, 32).map(usize::from) else {
            return Ok(None);
        };
        let Some(name_end) = header_end.checked_add(name_length) else {
            return Ok(None);
        };
        let Some(name) = directory.get(header_end..name_end) else {
            return Ok(None);
        };
        names.push(name.to_vec());

        let Some(next_position) = name_end
            .checked_add(extra_length)
            .and_then(|value| value.checked_add(comment_length))
        else {
            return Ok(None);
        };
        position = next_position;
    }

    Ok(Some(names))
}

fn find_end_of_central_directory(tail: &[u8]) -> Option<usize> {
    let last_start = tail.len().checked_sub(22)?;

    for position in (0..=last_start).rev() {
        let signature = tail.get(position..position + 4)?;
        if signature != &b"PK\x05\x06"[..] {
            continue;
        }
        let comment_length = read_u16_le(tail, position + 20)? as usize;
        if position + 22 + comment_length == tail.len() {
            return Some(position);
        }
    }

    None
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let slice = bytes.get(offset..end)?;
    let array: [u8; 2] = slice.try_into().ok()?;
    Some(u16::from_le_bytes(array))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice = bytes.get(offset..end)?;
    let array: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_le_bytes(array))
}

fn resolve_for_containment(path: &Path) -> Result<PathBuf, ArchiveError> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        let current_dir = std::env::current_dir().map_err(|source| ArchiveError::Io {
            action: "read current directory",
            path: PathBuf::from("."),
            source,
        })?;
        current_dir.join(path)
    };

    let normalized = normalize_absolute_path(&absolute);
    let mut missing: Vec<OsString> = Vec::new();
    let mut probe = normalized.clone();

    loop {
        match fs::canonicalize(&probe) {
            Ok(mut resolved) => {
                for part in missing.iter().rev() {
                    resolved.push(part);
                }
                return Ok(resolved);
            }
            Err(_) => {
                let Some(name) = probe.file_name().map(std::ffi::OsStr::to_os_string) else {
                    return Ok(normalized);
                };
                missing.push(name);
                if !probe.pop() {
                    return Ok(normalized);
                }
            }
        }
    }
}

fn normalize_absolute_path(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => normalized.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::Normal(segment) => normalized.push(segment),
        }
    }
    normalized
}
