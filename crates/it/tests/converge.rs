//! End to end (DR-114): the real server and two real daemons on one account converge.
//!
//! Device A signs up with a server invite, device B pairs and A approves it, both add a
//! folder for the same collection. A seeded random tree on A reaches B. Then both daemons
//! stop, each side edits, renames and deletes its own share of the files, and both edit one
//! common file differently (a conflict). After both start again the two folders must hold
//! the same names and bytes: every change from both sides, the conflicting file once under
//! its name and once as a conflict copy. Finally the server's data directory must contain
//! none of the file names or contents in clear.
//!
//! The seeds come from `OXIDRIVE_IT_SEEDS` (comma-separated, the Daily job runs several),
//! else one fixed seed. A failure names its seed and prints both daemons' logs.

#![cfg(unix)]
// One scenario told top to bottom; its helpers fail the test the way a #[test] body would.
#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::print_stderr,
    reason = "test helpers outside #[test] fns; one long scenario reads best in one piece; \
              a failure prints the folders' differences"
)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::{Duration, Instant};

use oxisoft_drive_it::daemon::DaemonProcess;
use oxisoft_drive_it::scan::find_plaintext;
use oxisoft_drive_it::server::ServerProcess;
use oxisoft_drive_it::tree::{Rng, Tree, snapshot};

/// The seeds to run, from the environment or one fixed default.
const SEEDS_VAR: &str = "OXIDRIVE_IT_SEEDS";
/// How long two devices may take to agree after a change.
const CONVERGE_TIMEOUT: Duration = Duration::from_secs(120);
/// Files in the first tree.
const FILES: usize = 16;

fn seeds() -> Vec<u64> {
    std::env::var(SEEDS_VAR).map_or_else(
        |_| vec![20_261_231],
        |text| {
            text.split(',')
                .filter(|part| !part.trim().is_empty())
                .map(|part| part.trim().parse().expect("OXIDRIVE_IT_SEEDS: numbers"))
                .collect()
        },
    )
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Runs the CLI and insists on exit 0; returns stdout.
fn ok(device: &DaemonProcess, args: &[&str]) -> String {
    let output: Output = device.cli(args).unwrap();
    assert!(
        output.status.success(),
        "oxidrive {args:?}: {}\nstdout: {}\nstderr: {}",
        output.status,
        text(&output.stdout),
        text(&output.stderr)
    );
    text(&output.stdout)
}

fn logs(device: &DaemonProcess) -> String {
    device
        .cli(["logs", "-n", "300"])
        .map_or_default(|output| text(&output.stdout))
}

/// Polls until `done` holds, or fails with both devices' logs.
fn wait_for(what: &str, seed: u64, devices: [&DaemonProcess; 2], mut done: impl FnMut() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(
            started.elapsed() < CONVERGE_TIMEOUT,
            "seed {seed}: {what} not within {CONVERGE_TIMEOUT:?}\n--- A ---\n{}\n--- B ---\n{}",
            logs(devices[0]),
            logs(devices[1])
        );
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Both folders equal and unchanged over two reads, and every folder idle: a pass that is
/// still running may change them again.
fn converged(a: &Path, b: &Path, devices: [&DaemonProcess; 2]) -> Option<Tree> {
    let first = snapshot(a).ok()?;
    if snapshot(b).ok()? != first {
        return None;
    }
    let idle = devices.iter().all(|device| {
        device
            .status()
            .is_ok_and(|output| text(&output.stdout).contains("idle, last sync"))
    });
    if !idle {
        return None;
    }
    std::thread::sleep(Duration::from_millis(300));
    (snapshot(a).ok()? == first && snapshot(b).ok()? == first).then_some(first)
}

fn write(root: &Path, relative: &str, bytes: &[u8]) {
    let path = root.join(relative);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, bytes).unwrap();
}

/// A file's bytes: random, with a marker the scanner looks for.
fn content(rng: &mut Rng, marker: &str) -> Vec<u8> {
    let mut bytes = format!("{marker}\n").into_bytes();
    let len = rng.below(3000);
    bytes.extend(rng.bytes(len));
    bytes
}

/// What one side does to its share of the files while the daemons are down; applied to the
/// folder and to `model` (the expected result) alike. Returns the new names and markers.
fn mutate(
    rng: &mut Rng,
    tag: &str,
    root: &Path,
    share: &[String],
    model: &mut Tree,
    needles: &mut Vec<String>,
) {
    for (i, name) in share.iter().enumerate() {
        match rng.below(4) {
            0 => {
                let marker = format!("it-edit-{tag}-{i}-{}", rng.next_u64());
                let bytes = content(rng, &marker);
                write(root, name, &bytes);
                model.insert(name.clone(), bytes);
                needles.push(marker);
            }
            1 => {
                let new = format!("renamed-{tag}-{i}-{}.dat", rng.next_u64() % 100_000);
                let new = if rng.below(2) == 0 {
                    new
                } else {
                    format!("moved-{tag}/{new}")
                };
                std::fs::create_dir_all(root.join(&new).parent().unwrap()).unwrap();
                std::fs::rename(root.join(name), root.join(&new)).unwrap();
                let bytes = model.remove(name).unwrap();
                model.insert(new.clone(), bytes);
                needles.push(new.rsplit('/').next().unwrap().to_owned());
                needles.push(format!("moved-{tag}"));
            }
            // At most two deletes per side: well under the mass-delete brake.
            2 if model.len() > FILES - 3 => {
                std::fs::remove_file(root.join(name)).unwrap();
                model.remove(name);
            }
            _ => {}
        }
    }
    let marker = format!("it-new-{tag}-{}", rng.next_u64());
    let name = format!("new-{tag}-{}.txt", rng.next_u64() % 100_000);
    let bytes = content(rng, &marker);
    write(root, &name, &bytes);
    model.insert(name.clone(), bytes);
    needles.push(marker);
    needles.push(name);
}

/// Prints which files differ between the two folders when the scenario fails while it is
/// alive (DR-153: a timeout said only "not within 120s", not what was missing where).
struct DiffOnPanic(PathBuf, PathBuf);

impl Drop for DiffOnPanic {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            return;
        }
        let a = snapshot(&self.0).unwrap_or_default();
        let b = snapshot(&self.1).unwrap_or_default();
        for (name, bytes) in &a {
            match b.get(name) {
                None => eprintln!("only on A: {name} ({} bytes)", bytes.len()),
                Some(other) if other != bytes => eprintln!(
                    "differs: {name} (A {} bytes, B {} bytes)",
                    bytes.len(),
                    other.len()
                ),
                Some(_) => {}
            }
        }
        for (name, bytes) in &b {
            if !a.contains_key(name) {
                eprintln!("only on B: {name} ({} bytes)", bytes.len());
            }
        }
    }
}

fn run(seed: u64) {
    let mut rng = Rng::new(seed);
    let mut needles: Vec<String> = Vec::new();
    let mut server = ServerProcess::start().unwrap();
    let origin = server.origin().to_owned();
    let mut a = DaemonProcess::start().unwrap();
    let mut b = DaemonProcess::start().unwrap();

    // Account: A signs up, B pairs, A approves, B learns of it in the background.
    let invite = server.invite().unwrap();
    ok(&a, &["signup", &origin, "--invite", &invite]);
    let pair = ok(&b, &["pair", &origin]);
    let code = pair
        .split_whitespace()
        .skip_while(|word| *word != "approve")
        .nth(1)
        .unwrap_or_else(|| panic!("no pairing code in {pair:?}"))
        .to_owned();
    ok(&a, &["approve", &code, "--name", "device-b"]);
    let signed_in = format!("server: {origin}");
    wait_for("B signed in", seed, [&a, &b], || {
        b.status()
            .is_ok_and(|output| text(&output.stdout).contains(&signed_in))
    });

    // The first tree on A, some files in a subfolder.
    let collection = format!("it-shared-{seed}");
    needles.push(collection.clone());
    let (root_a, root_b): (PathBuf, PathBuf) =
        (a.dir().join(&collection), b.dir().join(&collection));
    std::fs::create_dir(&root_a).unwrap();
    std::fs::create_dir(&root_b).unwrap();
    let mut model = Tree::new();
    let sub = format!("it-sub-{seed}");
    needles.push(sub.clone());
    for i in 0..FILES {
        let base = format!("it-file-{seed}-{i}.txt");
        let name = if i % 4 == 3 {
            format!("{sub}/{base}")
        } else {
            base.clone()
        };
        let marker = format!("it-content-{seed}-{i}-{}", rng.next_u64());
        let bytes = content(&mut rng, &marker);
        write(&root_a, &name, &bytes);
        model.insert(name, bytes);
        needles.push(base);
        needles.push(marker);
    }
    ok(&a, &["folder", "add", root_a.to_str().unwrap()]);
    ok(
        &b,
        &[
            "folder",
            "add",
            root_b.to_str().unwrap(),
            "--name",
            &collection,
        ],
    );
    let mut first = None;
    wait_for("first tree on B", seed, [&a, &b], || {
        first = converged(&root_a, &root_b, [&a, &b]);
        first.is_some()
    });
    assert_eq!(first.unwrap(), model, "seed {seed}: first tree");

    // Offline edits: each side its own share, plus one file both edit.
    assert_eq!(a.stop().unwrap().code(), Some(0));
    assert_eq!(b.stop().unwrap().code(), Some(0));
    let mut names: Vec<String> = model.keys().cloned().collect();
    rng.shuffle(&mut names);
    let common = names.pop().unwrap();
    let half = names.len() / 2;
    let (share_a, share_b) = names.split_at(half);
    mutate(&mut rng, "a", &root_a, share_a, &mut model, &mut needles);
    mutate(&mut rng, "b", &root_b, share_b, &mut model, &mut needles);
    let versions: BTreeSet<Vec<u8>> = ["a", "b"]
        .iter()
        .map(|side| {
            let marker = format!("it-conflict-{side}-{}", rng.next_u64());
            let bytes = content(&mut rng, &marker);
            let root = if *side == "a" { &root_a } else { &root_b };
            write(root, &common, &bytes);
            needles.push(marker);
            bytes
        })
        .collect();
    assert_eq!(versions.len(), 2);
    model.remove(&common);

    a.restart().unwrap();
    b.restart().unwrap();
    let mut last = None;
    let _diff = DiffOnPanic(root_a.clone(), root_b.clone());
    wait_for(
        "both folders after the offline edits",
        seed,
        [&a, &b],
        || {
            last = converged(&root_a, &root_b, [&a, &b]);
            last.is_some()
        },
    );
    let mut last = last.unwrap();

    // The common file: one version under its name, the other in a conflict copy next to it.
    let kept = last
        .remove(&common)
        .unwrap_or_else(|| panic!("seed {seed}: {common} is gone"));
    let (dir, file) = common
        .rsplit_once('/')
        .map_or(("", common.as_str()), |(d, f)| (d, f));
    let stem = file.rsplit_once('.').map_or(file, |(stem, _)| stem);
    let copies: Vec<String> = last
        .keys()
        .filter(|name| !model.contains_key(*name))
        .cloned()
        .collect();
    assert_eq!(copies.len(), 1, "seed {seed}: extra files {copies:?}");
    let copy = &copies[0];
    let prefix = if dir.is_empty() {
        format!("{stem} (conflict ")
    } else {
        format!("{dir}/{stem} (conflict ")
    };
    assert!(
        copy.starts_with(&prefix),
        "seed {seed}: {copy} is no conflict copy of {common}"
    );
    let other = last.remove(copy).unwrap();
    assert_eq!(
        [kept, other].into_iter().collect::<BTreeSet<_>>(),
        versions,
        "seed {seed}: both versions of {common} kept"
    );
    assert_eq!(last, model, "seed {seed}: the rest of the tree");

    // Nothing of ours in clear on the server (stopped, so its WAL is checkpointed too).
    assert_eq!(a.stop().unwrap().code(), Some(0));
    assert_eq!(b.stop().unwrap().code(), Some(0));
    assert_eq!(server.stop().unwrap().code(), Some(0));
    let needles: Vec<&[u8]> = needles.iter().map(String::as_bytes).collect();
    let found = find_plaintext(&server.data_dir(), &needles).unwrap();
    assert!(
        found.is_empty(),
        "seed {seed}: plaintext on the server: {found:?}"
    );
}

#[test]
fn two_devices_converge_through_the_server_and_it_sees_no_plaintext() {
    for seed in seeds() {
        run(seed);
    }
}
