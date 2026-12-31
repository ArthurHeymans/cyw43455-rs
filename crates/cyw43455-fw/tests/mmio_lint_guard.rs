//! Programmatic guard mirroring `fstart`'s `check_mmio_suppressions`:
//! no source outside `RAW_VOLATILE_SOURCES` may suppress `clippy::disallowed_methods`
//! or `clippy::disallowed_types` (which enforce barrier-aware MMIO / shared-RAM access).

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

const RAW_VOLATILE_SOURCES: &[&str] = &["firmware/cyw43455-fw-bare/src/mmio.rs"];

#[test]
fn only_mmio_suppresses_disallowed_volatile_lints() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("crate lives under <repo>/crates/cyw43455-fw");

    let mut stack: Vec<PathBuf> = ["crates", "firmware"]
        .iter()
        .map(|dir| root.join(dir))
        .collect();
    let mut violations = Vec::new();

    while let Some(dir) = stack.pop() {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", dir.display()))
            .map(|res| res.expect("dir entry").path())
            .collect();
        entries.sort();

        for entry in entries {
            if entry.is_dir() {
                if entry.file_name() != Some(OsStr::new("target")) {
                    stack.push(entry);
                }
                continue;
            }
            if entry.extension() != Some(OsStr::new("rs")) {
                continue;
            }
            let rel = entry
                .strip_prefix(root)
                .expect("under repo root")
                .to_string_lossy()
                .replace('\\', "/");
            if rel == "crates/cyw43455-fw/tests/mmio_lint_guard.rs"
                || RAW_VOLATILE_SOURCES.contains(&rel.as_str())
            {
                continue;
            }
            let text = std::fs::read_to_string(&entry)
                .unwrap_or_else(|e| panic!("failed to read {}: {e}", entry.display()));
            for (idx, line) in text.lines().enumerate() {
                if line.contains("clippy::disallowed_methods")
                    || line.contains("clippy::disallowed_types")
                    || line.contains("clippy::style")
                    || line.contains("clippy::all")
                {
                    violations.push(format!(
                        "{rel}:{}: suppresses the MMIO rule (or its lint group); use crate::mmio",
                        idx + 1
                    ));
                }
            }
        }
    }

    assert!(
        violations.is_empty(),
        "unauthorized MMIO lint suppressions:\n{}",
        violations.join("\n")
    );
}
