use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use manifest_guard::archive::{pack_directory, verify_archive};
use manifest_guard::{VerificationIssue, VerificationReport};

#[derive(Debug, Parser)]
#[command(
    name = "manifest-guard",
    version,
    about = "Pack directories with deterministic SHA-256 manifests and verify archives"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Pack a directory into a ZIP archive with a root MANIFEST.json
    Pack {
        /// Directory whose files are packed
        directory: PathBuf,
        /// Destination ZIP archive path
        archive: PathBuf,
    },
    /// Verify a ZIP archive against its root MANIFEST.json
    Verify {
        /// ZIP archive to verify
        archive: PathBuf,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Command::Pack { directory, archive } => match pack_directory(&directory, &archive) {
            Ok(summary) => {
                println!(
                    "packed {} file(s) into {}",
                    summary.file_count(),
                    archive.display()
                );
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("error: {error}");
                ExitCode::FAILURE
            }
        },
        Command::Verify { archive } => match verify_archive(&archive) {
            Ok(report) => {
                if report.is_clean() {
                    println!("verified: {}", archive.display());
                    ExitCode::SUCCESS
                } else {
                    print_findings(&report);
                    ExitCode::FAILURE
                }
            }
            Err(error) => {
                eprintln!("error: {error}");
                ExitCode::FAILURE
            }
        },
    }
}

fn print_findings(report: &VerificationReport) {
    for issue in report.issues() {
        match issue {
            VerificationIssue::Modified {
                path,
                expected,
                actual,
            } => println!("modified: {path} (expected {expected}, actual {actual})"),
            VerificationIssue::Unexpected { path, actual } => {
                println!("unexpected: {path} (actual {actual})");
            }
            VerificationIssue::Missing { path, expected } => {
                println!("missing: {path} (expected {expected})");
            }
        }
    }
}
