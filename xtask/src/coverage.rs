//! Per-crate line-coverage gate (engineering standards §2, Q-E1).
//!
//! Minimums only ever go up. Crates that exist only to support tests are measured but not
//! gated.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Component, Path};

/// Minimum line coverage in percent, by directory under `crates/`. `None` means not gated.
fn minimum(crate_dir: &str) -> Option<u64> {
    match crate_dir {
        // DR-96 ratcheted every gated crate to about 2 points under its measured coverage (CI
        // run 50997448158 on 5457eb3), so a real loss fails while normal churn passes. Raise
        // these when coverage grows; never lower them.
        "chunking" | "crypto" | "server-store" | "server-sqlite" | "server-postgres" => Some(97),
        "server" | "core" => Some(95),
        "proto" => Some(93),
        "client" => Some(92),
        "testkit" | "sim" | "it" => None,
        _ => Some(80),
    }
}

/// Covered and total lines of one crate.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct CrateCoverage {
    pub(crate) crate_dir: String,
    pub(crate) covered: u64,
    pub(crate) count: u64,
}

/// Sums the per-file line counts of a `cargo llvm-cov --json --summary-only` report by crate.
/// Files outside `crates_dir` (such as xtask itself) are ignored.
pub(crate) fn per_crate(report: &serde_json::Value, crates_dir: &Path) -> Vec<CrateCoverage> {
    let mut sums: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let files = report
        .pointer("/data/0/files")
        .and_then(serde_json::Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    for file in files {
        let Some(name) = file.get("filename").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let Ok(relative) = Path::new(name).strip_prefix(crates_dir) else {
            continue;
        };
        let Some(Component::Normal(dir)) = relative.components().next() else {
            continue;
        };
        let lines = |key: &str| {
            file.pointer(&format!("/summary/lines/{key}"))
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0)
        };
        let entry = sums.entry(dir.to_string_lossy().into_owned()).or_default();
        entry.0 += lines("covered");
        entry.1 += lines("count");
    }
    sums.into_iter()
        .map(|(crate_dir, (covered, count))| CrateCoverage {
            crate_dir,
            covered,
            count,
        })
        .collect()
}

/// One message per crate below its minimum. A crate without code yet passes.
pub(crate) fn failures(results: &[CrateCoverage]) -> Vec<String> {
    results
        .iter()
        .filter_map(|result| {
            let minimum = minimum(&result.crate_dir)?;
            (result.count > 0 && result.covered * 100 < minimum * result.count).then(|| {
                format!(
                    "{} has {}/{} lines covered, needs {minimum} %",
                    result.crate_dir, result.covered, result.count
                )
            })
        })
        .collect()
}

/// A human-readable summary table.
pub(crate) fn table(results: &[CrateCoverage]) -> String {
    let mut out = String::from("crate        lines covered  minimum\n");
    for result in results {
        let minimum =
            minimum(&result.crate_dir).map_or_else(|| "-".to_owned(), |m| format!("{m} %"));
        let covered = if result.count == 0 {
            "no code yet".to_owned()
        } else {
            format!("{}/{}", result.covered, result.count)
        };
        let _ = writeln!(out, "{:<12} {covered:<14} {minimum}", result.crate_dir);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn file(name: &str, covered: u64, count: u64) -> serde_json::Value {
        json!({ "filename": name, "summary": { "lines": { "covered": covered, "count": count } } })
    }

    fn report(files: &[serde_json::Value]) -> serde_json::Value {
        json!({ "data": [ { "files": files } ] })
    }

    fn cov(crate_dir: &str, covered: u64, count: u64) -> CrateCoverage {
        CrateCoverage {
            crate_dir: crate_dir.to_owned(),
            covered,
            count,
        }
    }

    #[test]
    fn sums_files_per_crate_and_ignores_files_outside_crates() {
        let report = report(&[
            file("/w/crates/core/src/lib.rs", 8, 10),
            file("/w/crates/core/src/sync.rs", 2, 10),
            file("/w/crates/server/src/main.rs", 5, 5),
            file("/w/xtask/src/main.rs", 0, 100),
        ]);
        let results = per_crate(&report, Path::new("/w/crates"));
        assert_eq!(results, vec![cov("core", 10, 20), cov("server", 5, 5)]);
    }

    #[test]
    fn malformed_report_yields_nothing() {
        assert_eq!(
            per_crate(&json!({}), Path::new("/w/crates")),
            [] as [CrateCoverage; 0]
        );
        let no_name = report(&[json!({ "summary": {} })]);
        assert_eq!(
            per_crate(&no_name, Path::new("/w/crates")),
            [] as [CrateCoverage; 0]
        );
    }

    /// Asserts that `crate_dir` passes at exactly `minimum` % and fails one line below it.
    fn assert_minimum(crate_dir: &str, minimum: u64) {
        assert_eq!(failures(&[cov(crate_dir, minimum, 100)]), [] as [String; 0]);
        let failed = failures(&[cov(crate_dir, minimum - 1, 100)]);
        assert_eq!(
            failed,
            vec![format!(
                "{crate_dir} has {}/100 lines covered, needs {minimum} %",
                minimum - 1
            )]
        );
    }

    #[test]
    fn best_covered_crates_need_ninety_seven_percent() {
        // DR-96: measured 98.8-100 %.
        for crate_dir in [
            "chunking",
            "crypto",
            "server-store",
            "server-sqlite",
            "server-postgres",
        ] {
            assert_minimum(crate_dir, 97);
        }
    }

    #[test]
    fn server_and_core_need_ninety_five_percent() {
        // DR-96: measured 96.5 % (server) and 96.2 % (core).
        assert_minimum("server", 95);
        assert_minimum("core", 95);
    }

    #[test]
    fn proto_needs_ninety_three_and_client_ninety_two_percent() {
        // DR-96: measured 95.0 % (proto) and 94.3 % (client).
        assert_minimum("proto", 93);
        assert_minimum("client", 92);
    }

    #[test]
    fn other_crates_need_eighty_percent() {
        assert_eq!(failures(&[cov("daemon", 80, 100)]), [] as [String; 0]);
        let failed = failures(&[cov("daemon", 79, 100)]);
        assert_eq!(failed, vec!["daemon has 79/100 lines covered, needs 80 %"]);
    }

    #[test]
    fn test_support_crates_and_empty_crates_are_not_gated() {
        assert_eq!(
            failures(&[cov("sim", 0, 100), cov("testkit", 1, 100)]),
            [] as [String; 0]
        );
        assert_eq!(failures(&[cov("core", 0, 0)]), [] as [String; 0]);
    }

    #[test]
    fn table_lists_every_crate() {
        let text = table(&[cov("core", 9, 10), cov("sim", 0, 0)]);
        assert!(text.contains("core         9/10           95 %"));
        assert!(text.contains("sim          no code yet    -"));
    }
}
