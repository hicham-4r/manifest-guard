# Engineering Rules

These rules apply to all work in this repository.

1. **Ask before using Git or the shell.** Get explicit approval before each Git operation or shell command, including read-only commands and Cargo commands. State the exact operation or command and wait for approval. Use dedicated file tools for ordinary reads and edits.
2. **Run Cargo single-threaded on Windows.** Set `CARGO_BUILD_JOBS=1` and `RUST_TEST_THREADS=1` in the environment of every Cargo invocation on Windows, including formatting, checks, linting, and tests.
3. **Keep the library free of `unwrap()`.** Do not use `.unwrap()` anywhere in library code, including its unit tests. Return errors, handle absent values explicitly, or use assertions appropriate to the test.
4. **Keep the core independent of I/O.** Core hashing and manifest verification accept file bytes or digests and logical paths as data. They do not open files, traverse directories, read ZIP archives, parse CLI arguments, or print output. The archive and CLI layers handle those responsibilities.
5. **Keep Cargo checks clean.** Before declaring a Rust change verified, run `cargo fmt --all -- --check`, `cargo check --all-targets`, `cargo clippy --all-targets -- -D warnings`, and `cargo test` with approval and the required Windows environment. Report any checks that could not be run.
