//! Re-runs the failed jobs of a workflow run that GitHub cancelled for runner capacity (DR-62).
//!
//! Hosted macOS arm64 runners sometimes run out: the queued job is cancelled unstarted with
//! the annotation "The job was not acquired by Runner of type hosted even after multiple
//! attempts" and main stays red until someone re-runs it by hand (DR-58). The
//! `rerun-capacity` workflow calls `cargo xtask rerun-capacity <run-id>` when CI or Daily
//! completes. A run is re-run at most twice (attempts 1 and 2: one re-run was not enough
//! when the macOS shortage lasted, DR-72) and only when every failed job carries that
//! annotation, so a real failure (or a run cancelled by a newer push) is never re-run.

use std::path::Path;
use std::process::Command;

use crate::{Error, say};

/// The annotation GitHub puts on a job no hosted runner picked up.
const CAPACITY_MARKER: &str = "was not acquired by Runner";

/// Job conclusions that make a run red.
const FAILED: [&str; 3] = ["failure", "cancelled", "timed_out"];

/// One job of a workflow run attempt, with the messages of its annotations.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Job {
    pub(crate) id: u64,
    pub(crate) name: String,
    pub(crate) conclusion: String,
    pub(crate) annotations: Vec<String>,
}

impl Job {
    fn failed(&self) -> bool {
        FAILED.contains(&self.conclusion.as_str())
    }

    fn capacity_cancelled(&self) -> bool {
        self.annotations
            .iter()
            .any(|message| message.contains(CAPACITY_MARKER))
    }
}

/// What to do with a run.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Decision {
    /// Re-run the failed jobs: these, all cancelled for capacity.
    Rerun(Vec<String>),
    /// Leave the run alone, for this reason.
    Skip(String),
}

/// The last attempt that may still be re-run: at most this many automatic re-runs.
const MAX_RERUNS: u64 = 2;

/// Decides from the run's attempt number and the jobs of that attempt.
pub(crate) fn decide(attempt: u64, jobs: &[Job]) -> Decision {
    if attempt > MAX_RERUNS {
        return Decision::Skip(format!(
            "attempt {attempt}: a run is re-run at most {MAX_RERUNS} times"
        ));
    }
    let failed: Vec<&Job> = jobs.iter().filter(|job| job.failed()).collect();
    if failed.is_empty() {
        return Decision::Skip("no failed job".to_owned());
    }
    let real: Vec<&str> = failed
        .iter()
        .filter(|job| !job.capacity_cancelled())
        .map(|job| job.name.as_str())
        .collect();
    if real.is_empty() {
        Decision::Rerun(failed.iter().map(|job| job.name.clone()).collect())
    } else {
        Decision::Skip(format!(
            "not a capacity cancel, left for a human: {}",
            real.join(", ")
        ))
    }
}

/// The jobs of a `GET .../actions/runs/{id}/attempts/{n}/jobs` response, annotations empty.
pub(crate) fn parse_jobs(response: &serde_json::Value) -> Vec<Job> {
    response["jobs"].as_array().map_or_default(|jobs| {
        jobs.iter()
            .filter_map(|job| {
                Some(Job {
                    id: job["id"].as_u64()?,
                    name: job["name"].as_str()?.to_owned(),
                    conclusion: job["conclusion"].as_str().unwrap_or_default().to_owned(),
                    annotations: Vec::new(),
                })
            })
            .collect()
    })
}

/// The messages of a `GET .../check-runs/{id}/annotations` response.
pub(crate) fn parse_annotations(response: &serde_json::Value) -> Vec<String> {
    response.as_array().map_or_default(|annotations| {
        annotations
            .iter()
            .filter_map(|annotation| annotation["message"].as_str().map(str::to_owned))
            .collect()
    })
}

/// `cargo xtask rerun-capacity <run-id> [--dry-run]`. Needs `gh` with a token (`GH_TOKEN`)
/// that may write actions; the repository comes from `GH_REPO` or the checkout's remote.
pub(crate) fn rerun_capacity(root: &Path, args: &[String]) -> Result<(), Error> {
    let dry_run = args.iter().any(|arg| arg == "--dry-run");
    let run_id = match args
        .iter()
        .filter(|arg| *arg != "--dry-run")
        .collect::<Vec<_>>()
        .as_slice()
    {
        [id] if !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_digit()) => (*id).clone(),
        _ => return Err(Error::Usage),
    };
    let base = "repos/{owner}/{repo}";
    let run = gh(root, &[&format!("{base}/actions/runs/{run_id}")])?;
    let attempt = run["run_attempt"].as_u64().unwrap_or(1);
    let mut jobs = parse_jobs(&gh(
        root,
        &[&format!(
            "{base}/actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100"
        )],
    )?);
    for job in jobs.iter_mut().filter(|job| job.failed()) {
        job.annotations = parse_annotations(&gh(
            root,
            &[&format!("{base}/check-runs/{}/annotations", job.id)],
        )?);
    }
    let name = run["name"].as_str().unwrap_or("?");
    match decide(attempt, &jobs) {
        Decision::Skip(reason) => say(&format!("{name} run {run_id}: skip, {reason}")),
        Decision::Rerun(names) if dry_run => say(&format!(
            "{name} run {run_id}: would re-run the failed jobs (capacity): {}",
            names.join(", ")
        )),
        Decision::Rerun(names) => {
            say(&format!(
                "{name} run {run_id}: re-running the failed jobs (capacity): {}",
                names.join(", ")
            ));
            gh(
                root,
                &[
                    "--method",
                    "POST",
                    &format!("{base}/actions/runs/{run_id}/rerun-failed-jobs"),
                ],
            )?;
        }
    }
    Ok(())
}

/// Runs `gh api <args>` and parses its JSON output (`null` when empty).
fn gh(root: &Path, args: &[&str]) -> Result<serde_json::Value, Error> {
    let output = Command::new("gh")
        .arg("api")
        .args(args)
        .current_dir(root)
        .output()
        .map_err(|source| Error::Io {
            what: "starting gh".to_owned(),
            source,
        })?;
    if !output.status.success() {
        return Err(Error::StepFailed(format!(
            "gh api {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    if output.stdout.iter().all(u8::is_ascii_whitespace) {
        return Ok(serde_json::Value::Null);
    }
    serde_json::from_slice(&output.stdout)
        .map_err(|error| Error::StepFailed(format!("gh api {}: not JSON: {error}", args.join(" "))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const NOT_ACQUIRED: &str =
        "The job was not acquired by Runner of type hosted even after multiple attempts";
    const QUEUE_NOTICE: &str = "Due to capacity constraints, jobs targeting macOS arm64 runners may experience longer queue times.";

    fn job(name: &str, conclusion: &str, annotations: &[&str]) -> Job {
        Job {
            id: 1,
            name: name.to_owned(),
            conclusion: conclusion.to_owned(),
            annotations: annotations.iter().map(|&a| a.to_owned()).collect(),
        }
    }

    #[test]
    fn reruns_a_first_attempt_whose_only_failure_is_a_capacity_cancel() {
        // CI 48852127066 attempt 1 (2026-12-12).
        let jobs = [
            job("cargo xtask test (windows-latest)", "success", &[]),
            job("cargo xtask ci (Linux)", "success", &[]),
            job(
                "cargo xtask test (macos-latest)",
                "cancelled",
                &[NOT_ACQUIRED, QUEUE_NOTICE],
            ),
        ];
        assert_eq!(
            decide(1, &jobs),
            Decision::Rerun(vec!["cargo xtask test (macos-latest)".to_owned()])
        );
    }

    #[test]
    fn reruns_several_capacity_cancels_at_once() {
        let jobs = [
            job("ios (aarch64-apple-ios)", "cancelled", &[NOT_ACQUIRED]),
            job("ios (aarch64-apple-ios-sim)", "failure", &[NOT_ACQUIRED]),
            job("deny", "success", &[]),
        ];
        assert!(matches!(decide(1, &jobs), Decision::Rerun(names) if names.len() == 2));
    }

    #[test]
    fn reruns_a_second_attempt_cancelled_for_capacity_again() {
        // Daily 49839887826 (2026-12-16): the iOS job was not acquired on attempts 1 and 2.
        let jobs = [
            job("client lib (iOS)", "cancelled", &[NOT_ACQUIRED]),
            job("cargo xtask deny", "success", &[]),
        ];
        assert_eq!(
            decide(2, &jobs),
            Decision::Rerun(vec!["client lib (iOS)".to_owned()])
        );
    }

    #[test]
    fn never_reruns_a_third_attempt() {
        let jobs = [job("test (macos-latest)", "cancelled", &[NOT_ACQUIRED])];
        assert!(matches!(decide(3, &jobs), Decision::Skip(reason) if reason.contains("attempt 3")));
        assert!(matches!(decide(4, &jobs), Decision::Skip(_)));
    }

    #[test]
    fn never_reruns_a_real_failure_on_the_second_attempt() {
        let jobs = [job("client lib (iOS)", "failure", &["exit code 101"])];
        assert!(matches!(decide(2, &jobs), Decision::Skip(reason) if reason.contains("iOS")));
    }

    #[test]
    fn skips_a_green_run() {
        let jobs = [job("ci", "success", &[]), job("docs", "skipped", &[])];
        assert_eq!(decide(1, &jobs), Decision::Skip("no failed job".to_owned()));
    }

    #[test]
    fn never_reruns_a_real_failure_even_next_to_a_capacity_cancel() {
        let jobs = [
            job(
                "cargo xtask ci (Linux)",
                "failure",
                &["Process completed with exit code 1."],
            ),
            job(
                "cargo xtask test (macos-latest)",
                "cancelled",
                &[NOT_ACQUIRED],
            ),
        ];
        assert!(matches!(
            decide(1, &jobs),
            Decision::Skip(reason) if reason.ends_with("cargo xtask ci (Linux)")
        ));
    }

    #[test]
    fn never_reruns_a_run_cancelled_by_a_newer_push() {
        // Concurrency cancels carry no capacity annotation; the queue notice alone is not one.
        let jobs = [
            job("ci", "cancelled", &[]),
            job("test (macos-latest)", "cancelled", &[QUEUE_NOTICE]),
        ];
        assert!(matches!(decide(1, &jobs), Decision::Skip(_)));
    }

    #[test]
    fn a_timed_out_job_counts_as_failed() {
        let jobs = [job("fuzz", "timed_out", &[])];
        assert!(matches!(decide(1, &jobs), Decision::Skip(reason) if reason.contains("fuzz")));
    }

    #[test]
    fn parses_jobs_and_annotations() {
        let jobs = json!({ "total_count": 3, "jobs": [
            { "id": 150_220_263_992_u64, "name": "test (macos-latest)", "conclusion": "cancelled" },
            { "id": 2, "name": "running", "conclusion": null },
            { "name": "no id" },
        ]});
        assert_eq!(
            parse_jobs(&jobs),
            vec![
                Job {
                    id: 150_220_263_992,
                    name: "test (macos-latest)".to_owned(),
                    conclusion: "cancelled".to_owned(),
                    annotations: Vec::new(),
                },
                Job {
                    id: 2,
                    name: "running".to_owned(),
                    conclusion: String::new(),
                    annotations: Vec::new(),
                },
            ]
        );
        assert_eq!(parse_jobs(&json!({})), Vec::new());

        let annotations = json!([
            { "annotation_level": "failure", "message": NOT_ACQUIRED },
            { "annotation_level": "notice" },
        ]);
        assert_eq!(
            parse_annotations(&annotations),
            vec![NOT_ACQUIRED.to_owned()]
        );
        assert_eq!(parse_annotations(&json!(null)), Vec::<String>::new());
    }

    #[test]
    fn rejects_a_bad_run_id_before_calling_gh() {
        let root = Path::new(".");
        for args in [
            vec![],
            vec!["12; rm".to_owned()],
            vec![String::new()],
            vec!["1".to_owned(), "2".to_owned()],
        ] {
            assert!(matches!(rerun_capacity(root, &args), Err(Error::Usage)));
        }
    }
}
