# manifest-guard Build Plan

`manifest-guard` is a Rust CLI that packs a directory into a `.zip` archive with a root `MANIFEST.json`. The manifest records a SHA-256 digest for every archived input file. The `verify` subcommand compares the archive contents to that manifest and reports modified, extra, and missing files.

## Phase 1: Core types and deterministic manifest logic

- Define types for the manifest, file entries, and verification results. Use relative, `/`-separated paths, lowercase hexadecimal SHA-256 digests, and a stable path sort order. Fix the JSON serialization format so identical paths and file bytes produce identical manifest bytes regardless of traversal order.
- Use an established Rust SHA-256 library to hash raw file bytes. Keep hashing, manifest serialization, and verification in the core library, with no filesystem, ZIP, or CLI dependencies.
- Compare expected and observed file entries by path. Report digest mismatches, unexpected paths, and absent paths in stable order. Reject malformed manifests and duplicate paths rather than silently accepting ambiguous entries.
- Add unit tests for known SHA-256 vectors, deterministic serialization across input orders, empty inputs, malformed manifests, and each verification result.

## Phase 2: ZIP packing, unpacking, and CLI

- Use `clap` for `pack <directory> <archive.zip>` and `verify <archive.zip>`. Keep argument parsing, diagnostics, and exit status in the CLI layer.
- For `pack`, walk the input directory, translate file paths into the core path format, and hash the same bytes written to the archive. Reserve the root `MANIFEST.json` path for the generated manifest. Reject unsupported entries such as symlinks, and reject output paths inside the input directory.
- For `verify`, read and decompress ZIP entries directly without extracting them to disk. Require exactly one root `MANIFEST.json`, reject unsafe or duplicate entry paths, and pass observed file digests to the core. Print all verification findings and return a nonzero exit status for a mismatch or unreadable or invalid archive.

## Phase 3: End-to-end tests and README

- Exercise the built binary against temporary directories and ZIP fixtures. Cover a clean round trip, nested and empty files, deterministic manifest bytes across repeated packs, and modified, extra, and missing files. Check diagnostics and exit statuses for mismatches and invalid archives.
- Write `README.md` with build and usage examples, the manifest format, exit status behavior, and the Windows Cargo settings. Explain that verification detects differences from the embedded manifest; it does not authenticate an archive if both its contents and manifest can be replaced.
