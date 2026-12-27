# manifest-guard

`manifest-guard` is a Rust command-line tool that packs a directory into a `.zip` archive with a root `MANIFEST.json` recording a SHA-256 digest for every archived file. Its `verify` subcommand compares archive contents against that embedded manifest and reports modified, unexpected, and missing files.

The manifest is deterministic: identical logical paths and file bytes always produce identical manifest bytes, regardless of directory traversal order.

## Features

- `pack <directory> <archive.zip>`: recursively pack regular files into a ZIP archive with deflate compression and a generated root `MANIFEST.json`.
- `verify <archive.zip>`: inspect ZIP entries directly without extracting them to disk and compare them to the embedded manifest.
- Deterministic manifest serialization with sorted paths, fixed JSON field order, and a trailing newline.
- Streaming SHA-256 hashing of the exact bytes written to each archive entry.
- Clear diagnostics and nonzero exit statuses for mismatches, invalid archives, and pack errors.
- Safety checks for symlinks, output paths inside the input directory, reserved manifest paths, unsafe archive paths, duplicate entries, and directory entries.
- Core hashing, manifest serialization, and verification logic that is independent of filesystem, ZIP, and CLI concerns.

## Requirements and build

You need a Rust toolchain with Cargo. On Windows, this repository requires Cargo to run single-threaded by setting these environment variables for every Cargo command:

```powershell
$env:CARGO_BUILD_JOBS = "1"
$env:RUST_TEST_THREADS = "1"
```

Build a release binary:

```powershell
$env:CARGO_BUILD_JOBS = "1"
$env:RUST_TEST_THREADS = "1"

cargo build --release
```

The built executable is:

```text
target\release\manifest-guard.exe
```

The examples below use `manifest-guard`; on Windows you can use `.\target\release\manifest-guard.exe` or add the release directory to your `PATH`.

## Quick start

Pack a directory:

```powershell
.\target\release\manifest-guard.exe pack .\my-project .\my-project.zip
```

Verify the resulting archive:

```powershell
.\target\release\manifest-guard.exe verify .\my-project.zip
```

A clean archive prints a success line and exits with status `0`.

## Command reference

### `pack <directory> <archive.zip>`

Recursively walks `<directory>` and writes a ZIP archive to `<archive.zip>`.

Example:

```powershell
.\target\release\manifest-guard.exe pack .\my-project .\my-project.zip
```

Behavior:

- Every regular file below the input directory becomes one ZIP entry.
- File paths are translated to relative, `/`-separated logical paths in stable lexicographic order.
- Each file is read in chunks; those exact bytes are both hashed and written to the ZIP entry.
- The generated manifest is written last at the reserved root path `MANIFEST.json`.
- Empty directories are ignored because the archive format represents files and the manifest only; directory entries are not written.
- The output archive path must not be inside the input directory.

Rejected inputs include:

- Symlinks and other non-regular filesystem entries.
- An input root file named `MANIFEST.json`, because that root path is reserved for the generated manifest. Nested files such as `subdir/MANIFEST.json` are allowed.
- Non-UTF-8 or otherwise invalid logical paths.
- A non-directory input path.
- An output path inside the input directory.

### `verify <archive.zip>`

Verifies the contents of a ZIP archive against its root `MANIFEST.json`.

Example:

```powershell
.\target\release\manifest-guard.exe verify .\my-project.zip
```

Behavior:

- Decompresses entries directly in memory; nothing is extracted to disk.
- Requires exactly one root `MANIFEST.json`.
- Hashes every non-manifest file entry and compares observed paths and digests with the manifest using stable path order.
- Prints every finding in path order.

Cleaning archive output:

```text
verified: my-project.zip
```

Finding output:

```text
modified: src/lib.rs (expected <expected-sha256>, actual <actual-sha256>)
unexpected: notes.txt (actual <actual-sha256>)
missing: README.md (expected <expected-sha256>)
```

Rejected archives include:

- Missing, unreadable, or non-ZIP archive files.
- Archives without a root `MANIFEST.json`.
- Malformed manifests, unsupported manifest versions, invalid paths or digests, and duplicate manifest paths.
- Duplicate ZIP entry paths, including duplicates that the ZIP reader would otherwise collapse.
- Unsafe entry paths such as absolute paths, backslash paths, drive prefixes, empty segments, `.` segments, or `..` traversal segments.
- Directory entries in the ZIP archive.
- Invalid or unreadable compressed entry data.

## Manifest format

The manifest is deterministic UTF-8 JSON with fixed field order, entries sorted by path, two-space indentation, and a trailing newline.

Example:

```json
{
  "version": 1,
  "files": [
    {
      "path": "empty.bin",
      "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    },
    {
      "path": "src/lib.rs",
      "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    }
  ]
}
```

Format rules:

- Top-level fields are `version` and `files`.
- `version` must be `1`.
- Each file entry has exactly `path` and `sha256`.
- `path` is a relative logical path using `/` separators. It must not be empty, absolute, or contain backslashes, drive prefixes, NUL bytes, empty segments, `.` segments, or `..` segments.
- `sha256` is exactly 64 lowercase hexadecimal characters.
- Paths must be unique and are sorted in stable lexicographic order.
- Unknown fields, malformed JSON, unsupported versions, invalid paths or digests, and duplicate paths are rejected.
- `MANIFEST.json` itself is not listed in `files`; it is the manifest file at the archive root.

Because entries are sorted and serialized with a fixed field order, the same set of paths and file bytes produces identical manifest bytes on repeated packs and regardless of directory traversal order.

## Exit status

| Status | Meaning |
| --- | --- |
| `0` | `pack` succeeded, or `verify` found no differences. |
| `1` | `verify` found modified, unexpected, or missing entries, or `pack`/`verify` failed because of an I/O, archive, manifest, or path error. |
| Nonzero | Invalid command-line usage is reported by `clap` (typically status `2`). |

Verification findings are printed to standard output; error diagnostics are printed to standard error.

## Library layout

The crate is split into layers so the core logic stays independent of I/O:

- `src/lib.rs`: core `Sha256Digest`, `Sha256Hasher`, `FileEntry`, `Manifest`, path validation, manifest serialization/parsing, and `verify`.
- `src/archive.rs`: filesystem traversal, ZIP packing and reading, logical path translation, and archive verification.
- `src/main.rs`: `clap` argument parsing, user-facing diagnostics, output formatting, and exit status handling.
- `tests/cli.rs`: end-to-end CLI integration tests using temporary directories and ZIP fixtures.

The core hashing and verification functions accept bytes, digests, and logical paths as data; they do not open files, traverse directories, read ZIP archives, parse CLI arguments, or print output.

## Development checks

Run all checks and tests with the Windows environment variables:

```powershell
$env:CARGO_BUILD_JOBS = "1"
$env:RUST_TEST_THREADS = "1"

cargo fmt --all -- --check
cargo check --all-targets
cargo clippy --all-targets -- -D warnings
cargo test
```

The test suite covers SHA-256 vectors, deterministic manifest serialization, malformed manifests, verification findings, clean round trips, nested and empty files, tampered archives, missing and extra entries, invalid archives, and pack safety rejections.

## Verification limits

Verification detects differences between the archive contents and the `MANIFEST.json` embedded in that same archive. It does **not** authenticate the archive: if an attacker can replace both the archive contents and the embedded manifest, the modified archive will verify successfully.

To establish authenticity, compare the archive or manifest against a trusted external reference, for example by recording the manifest's SHA-256 digest out of band, storing it in a trusted location, or signing the manifest with a key you control.
