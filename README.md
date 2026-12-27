# manifest-guard

`manifest-guard` packs a directory into a `.zip` archive with a root `MANIFEST.json` recording a SHA-256 digest for every archived file. `manifest-guard verify` checks archive contents against that embedded manifest and reports modified, unexpected, and missing files.

## Build

On Windows, run Cargo commands single-threaded by setting the environment variables required by this repository:

```powershell
$env:CARGO_BUILD_JOBS = "1"
$env:RUST_TEST_THREADS = "1"

cargo build --release
```

The built executable is `target\release\manifest-guard.exe`.

Run the checks and tests with the same environment variables:

```powershell
$env:CARGO_BUILD_JOBS = "1"
$env:RUST_TEST_THREADS = "1"

cargo fmt --all -- --check
cargo check --all-targets
cargo clippy --all-targets -- -D warnings
cargo test
```

## Usage

### Pack a directory

```text
manifest-guard pack <directory> <archive.zip>
```

Example:

```powershell
.\target\release\manifest-guard.exe pack .\my-project .\my-project.zip
```

`pack` recursively walks the input directory, translates paths to relative `/`-separated paths, hashes the exact bytes written to each ZIP entry, and writes the generated manifest at root `MANIFEST.json`. Files are written in stable path order.

Packing rejects:

- symlinks and other non-regular entries,
- an input root file named `MANIFEST.json`, because that path is reserved for the generated manifest,
- an output archive path inside the input directory.

### Verify an archive

```text
manifest-guard verify <archive.zip>
```

Example:

```powershell
.\target\release\manifest-guard.exe verify .\my-project.zip
```

A clean archive prints a success line and exits with status `0`. Differences are printed in path order, for example:

```text
modified: src/lib.rs (expected <sha256>, actual <sha256>)
unexpected: notes.txt (actual <sha256>)
missing: README.md (expected <sha256>)
```

`verify` reads and decompresses ZIP entries directly without extracting them to disk. It requires exactly one root `MANIFEST.json`, rejects unsafe or duplicate entry paths, rejects directory entries, and exits nonzero for any finding or invalid archive.

## Manifest format

The manifest is deterministic UTF-8 JSON with fixed field order, entries sorted by path, two-space indentation, and a trailing newline:

```json
{
  "version": 1,
  "files": [
    {
      "path": "src/lib.rs",
      "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    }
  ]
}
```

Rules:

- `version` must be `1`.
- Each `path` is relative, uses `/` separators, and must not be absolute, contain backslashes, drive prefixes, empty segments, `.` or `..` segments, or NUL bytes.
- Each `sha256` is exactly 64 lowercase hexadecimal characters.
- Paths must be unique and are sorted in stable lexicographic order.
- Unknown fields, malformed JSON, unsupported versions, invalid paths or digests, and duplicate paths are rejected.

The same input paths and file bytes always produce identical manifest bytes regardless of directory traversal order.

## Exit status

| Status | Meaning |
| --- | --- |
| `0` | `pack` succeeded, or `verify` found no differences. |
| `1` | `verify` found modified, unexpected, or missing entries, or `pack`/`verify` failed because of an I/O, archive, manifest, or path error. |
| Nonzero | Invalid command-line usage is reported by `clap` (typically status `2`). |

## Verification limits

Verification detects differences between the archive contents and the `MANIFEST.json` embedded in that same archive. It does **not** authenticate the archive: if an attacker can replace both the archive contents and the embedded manifest, the modified archive will verify successfully. To establish authenticity, compare the manifest digest or archive against a trusted external reference or use a digital signature.
