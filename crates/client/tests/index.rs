//! [`SqliteIndex`]: the index conformance suite, and what only a file has (surviving a
//! reopen, refusing a newer format).

#![cfg(test)]

use oxisoft_drive_client::SqliteIndex;
use oxisoft_drive_core::{IndexStore, IndexTxn};

async fn fresh() -> (SqliteIndex, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))
        .await
        .unwrap();
    (index, dir)
}

oxisoft_drive_testkit::index_conformance_tests!(fresh());

#[tokio::test]
async fn the_index_survives_a_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("index.sqlite");
    let index = SqliteIndex::open(&file).await.unwrap();
    oxisoft_drive_testkit::index_conformance::round_trips_every_kind(&index).await;
    let before = index.load().await.unwrap();
    drop(index);
    let reopened = SqliteIndex::open(&file).await.unwrap();
    assert_eq!(reopened.load().await.unwrap(), before);
    reopened
        .apply(IndexTxn {
            counter: Some(99),
            ..IndexTxn::default()
        })
        .await
        .unwrap();
    assert_eq!(reopened.load().await.unwrap().counter, 99);
}

/// The index and its WAL are readable by their owner only, also when an older version left
/// them wider (DR-138).
#[cfg(unix)]
#[tokio::test]
async fn the_index_files_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let mode =
        |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("index.sqlite");
    let wal = dir.path().join("index.sqlite-wal");
    let index = SqliteIndex::open(&file).await.unwrap();
    index
        .apply(IndexTxn {
            counter: Some(1),
            ..IndexTxn::default()
        })
        .await
        .unwrap();
    assert_eq!(mode(&file), 0o600);
    assert_eq!(mode(&wal), 0o600);
    drop(index);

    let old = dir.path().join("old.sqlite");
    let old_wal = dir.path().join("old.sqlite-wal");
    for path in [&old, &old_wal] {
        std::fs::write(path, b"").unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    let _index = SqliteIndex::open(&old).await.unwrap();
    assert_eq!(mode(&old), 0o600);
    assert_eq!(mode(&old_wal), 0o600);
}

/// A deleted file's name is gone from the database and its WAL, not just unlinked (DR-138).
#[tokio::test]
async fn a_removed_name_leaves_no_trace_on_disk() {
    use oxisoft_drive_core::{BaseEntry, BaseKind, RelPath};
    use oxisoft_drive_proto::{DeviceId, NodeId, Version};

    const MARKER: &str = "dr138-unique-marker-7f3a9c";
    let found = |path: &std::path::Path| {
        std::fs::read(path).is_ok_and(|bytes| {
            bytes
                .windows(MARKER.len())
                .any(|window| window == MARKER.as_bytes())
        })
    };
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("index.sqlite");
    let wal = dir.path().join("index.sqlite-wal");
    let index = SqliteIndex::open(&file).await.unwrap();
    let node = NodeId::from_bytes([9; 16]);
    let entry = |name: &str| BaseEntry {
        path: RelPath::parse(name).unwrap(),
        kind: BaseKind::Folder { file_id: 1 },
        version: Version {
            device: DeviceId::from_bytes([3; 16]),
            counter: 1,
        },
    };
    index
        .apply(IndexTxn {
            put: vec![
                (node, entry(&format!("{MARKER}.txt"))),
                (NodeId::from_bytes([8; 16]), entry("kept.txt")),
            ],
            ..IndexTxn::default()
        })
        .await
        .unwrap();
    // Move the row into the database file itself, as a long-running client would.
    let options = sqlx::sqlite::SqliteConnectOptions::new().filename(&file);
    let pool = sqlx::SqlitePool::connect_with(options).await.unwrap();
    sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
    assert!(
        found(&file),
        "the check must see the name before the delete"
    );

    index
        .apply(IndexTxn {
            remove: vec![node],
            ..IndexTxn::default()
        })
        .await
        .unwrap();
    assert!(!found(&file), "the name is still in the database");
    assert!(!found(&wal), "the name is still in the WAL");
    assert_eq!(index.load().await.unwrap().base.len(), 1);
}

#[tokio::test]
async fn a_newer_format_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("index.sqlite");
    drop(SqliteIndex::open(&file).await.unwrap());
    // Options rather than a URL: a Windows path doesn't make a valid URL.
    let options = sqlx::sqlite::SqliteConnectOptions::new().filename(&file);
    let pool = sqlx::SqlitePool::connect_with(options).await.unwrap();
    sqlx::query("UPDATE state SET format = 2")
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
    let refused = SqliteIndex::open(&file).await.unwrap_err();
    assert!(refused.0.contains("format 2"), "{refused}");
    assert!(
        SqliteIndex::open(&dir.path().join("missing").join("index.sqlite"))
            .await
            .is_err()
    );
}
