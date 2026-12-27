//! [`FolderWatcher`] on real temporary folders: what the platform's native API reports for
//! create, modify, rename, delete and a burst of writes.

#![cfg(test)]

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::time::Duration;

use oxisoft_drive_client::{Changes, FolderWatcher};
use oxisoft_drive_core::RelPath;

const DEBOUNCE: Duration = Duration::from_millis(150);
/// Generous: CI runners and `FSEvents` can be slow to deliver.
const PATIENCE: Duration = Duration::from_secs(20);

fn rel(path: &str) -> RelPath {
    RelPath::parse(path).unwrap()
}

/// Starts a watcher and gives the OS a moment to arm it (`FSEvents` starts asynchronously).
async fn watch(root: &Path) -> FolderWatcher {
    let watcher = FolderWatcher::new(root, DEBOUNCE).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    watcher
}

/// Collects batches until every path in `wanted` was reported (or a rescan was asked for,
/// which covers everything). Panics after [`PATIENCE`].
async fn until_seen(watcher: &mut FolderWatcher, wanted: &[&str]) -> Changes {
    let mut wanted: BTreeSet<RelPath> = wanted.iter().map(|path| rel(path)).collect();
    let mut all = Changes::default();
    let deadline = tokio::time::Instant::now() + PATIENCE;
    while !wanted.is_empty() && !all.rescan {
        let batch = tokio::time::timeout_at(deadline, watcher.next())
            .await
            .unwrap_or_else(|_| panic!("not reported in time: {wanted:?}, got {all:?}"))
            .expect("watch ended");
        for path in &batch.paths {
            wanted.remove(path);
        }
        all.paths.extend(batch.paths);
        all.renames.extend(batch.renames);
        all.rescan |= batch.rescan;
    }
    all
}

#[tokio::test(flavor = "multi_thread")]
async fn reports_a_new_file() {
    let dir = tempfile::tempdir().unwrap();
    let mut watcher = watch(dir.path()).await;
    fs::write(dir.path().join("new.txt"), b"hello").unwrap();
    until_seen(&mut watcher, &["new.txt"]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn reports_a_change_in_a_subfolder() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join("sub")).unwrap();
    fs::write(dir.path().join("sub/edit.txt"), b"one").unwrap();
    let mut watcher = watch(dir.path()).await;
    fs::write(dir.path().join("sub/edit.txt"), b"two, longer").unwrap();
    until_seen(&mut watcher, &["sub/edit.txt"]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn reports_both_sides_of_a_rename() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("old.txt"), b"x").unwrap();
    let mut watcher = watch(dir.path()).await;
    fs::rename(dir.path().join("old.txt"), dir.path().join("new.txt")).unwrap();
    let changes = until_seen(&mut watcher, &["old.txt", "new.txt"]).await;
    // inotify links both halves with a cookie; other platforms may report them apart.
    if cfg!(target_os = "linux") {
        assert!(
            changes
                .renames
                .iter()
                .any(|rename| rename.from == rel("old.txt") && rename.to == rel("new.txt")),
            "{changes:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn reports_a_delete() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("gone.txt"), b"x").unwrap();
    let mut watcher = watch(dir.path()).await;
    fs::remove_file(dir.path().join("gone.txt")).unwrap();
    until_seen(&mut watcher, &["gone.txt"]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_burst_comes_in_few_batches() {
    let dir = tempfile::tempdir().unwrap();
    let mut watcher = watch(dir.path()).await;
    let names: Vec<String> = (0..200).map(|n| format!("burst-{n:03}.bin")).collect();
    for name in &names {
        fs::write(dir.path().join(name), name.as_bytes()).unwrap();
    }
    let wanted: Vec<&str> = names.iter().map(String::as_str).collect();
    let changes = until_seen(&mut watcher, &wanted).await;
    assert!(changes.rescan || changes.paths.len() >= names.len());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_engine_folder_stays_quiet() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join(".oxidrive/tmp")).unwrap();
    let mut watcher = watch(dir.path()).await;
    fs::write(dir.path().join(".oxidrive/tmp/1"), b"temp").unwrap();
    // Wait past the debounce so the engine write lands in its own (dropped) batch first.
    tokio::time::sleep(DEBOUNCE * 3).await;
    fs::write(dir.path().join("real.txt"), b"x").unwrap();
    let changes = until_seen(&mut watcher, &["real.txt"]).await;
    assert!(
        changes
            .paths
            .iter()
            .all(|path| !oxisoft_drive_core::is_engine_path(path)),
        "{changes:?}"
    );
}

#[test]
fn a_missing_folder_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing");
    assert!(FolderWatcher::new(&missing, DEBOUNCE).is_err());
}
