//! A synced folder as a map, to compare two devices, and a small seeded random source for
//! the edits tests make.

use std::collections::BTreeMap;
use std::path::Path;

/// Every regular file under a folder: its path relative to the folder (`/`-separated) and
/// its bytes. The engine's own entries (names starting with `.oxidrive`) are left out.
/// Directories only show through the files in them.
pub type Tree = BTreeMap<String, Vec<u8>>;

/// Reads the whole folder.
///
/// # Errors
///
/// A directory or file couldn't be read (a file the engine replaces meanwhile shows up as
/// an error; callers that poll just try again).
pub fn snapshot(root: &Path) -> std::io::Result<Tree> {
    let mut tree = Tree::new();
    walk(root, "", &mut tree)?;
    Ok(tree)
}

fn walk(dir: &Path, prefix: &str, tree: &mut Tree) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with(".oxidrive") {
            continue;
        }
        let relative = format!("{prefix}{name}");
        let kind = entry.file_type()?;
        if kind.is_dir() {
            walk(&entry.path(), &format!("{relative}/"), tree)?;
        } else if kind.is_file() {
            tree.insert(relative, std::fs::read(entry.path())?);
        }
    }
    Ok(())
}

/// A seeded pseudo-random source (`xorshift64*`): the same seed gives the same edits on
/// every platform, so a failing seed can be replayed. Not for anything secret.
#[derive(Debug, Clone)]
pub struct Rng(u64);

impl Rng {
    /// A source for `seed` (any value, 0 included).
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self((seed ^ 0x9e37_79b9_7f4a_7c15) | 1)
    }

    /// The next 64 random bits.
    pub const fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// A number in `0..bound` (`bound` > 0).
    pub fn below(&mut self, bound: usize) -> usize {
        let bound = u64::try_from(bound.max(1)).unwrap_or(u64::MAX);
        usize::try_from(self.next_u64() % bound).unwrap_or(0)
    }

    /// `len` random bytes.
    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next_u64().to_le_bytes()[0]).collect()
    }

    /// Shuffles `items` in place (Fisher-Yates).
    pub fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            items.swap(i, self.below(i + 1));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_lists_files_by_relative_path_and_skips_the_engine_folder() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("sub/deeper")).unwrap();
        std::fs::create_dir(dir.path().join(".oxidrive")).unwrap();
        std::fs::create_dir(dir.path().join("empty")).unwrap();
        std::fs::write(dir.path().join("a.txt"), b"a").unwrap();
        std::fs::write(dir.path().join("sub/deeper/b"), b"bb").unwrap();
        std::fs::write(dir.path().join(".oxidrive/state"), b"x").unwrap();
        std::fs::write(dir.path().join(".oxidrive-tmp-1"), b"x").unwrap();
        let tree = snapshot(dir.path()).unwrap();
        let expected: Tree = [
            ("a.txt".to_owned(), b"a".to_vec()),
            ("sub/deeper/b".to_owned(), b"bb".to_vec()),
        ]
        .into_iter()
        .collect();
        assert_eq!(tree, expected);
    }

    #[test]
    fn the_rng_is_deterministic_per_seed_and_stays_in_bounds() {
        let (mut one, mut two) = (Rng::new(7), Rng::new(7));
        let first: Vec<u64> = (0..8).map(|_| one.next_u64()).collect();
        let second: Vec<u64> = (0..8).map(|_| two.next_u64()).collect();
        assert_eq!(first, second);
        let mut other = Rng::new(8);
        assert_ne!(first, (0..8).map(|_| other.next_u64()).collect::<Vec<_>>());
        assert_ne!(Rng::new(0).next_u64(), 0);
        let mut rng = Rng::new(1);
        assert!((0..1000).all(|_| rng.below(5) < 5));
        assert_eq!(rng.bytes(9).len(), 9);
        let mut items: Vec<u32> = (0..20).collect();
        rng.shuffle(&mut items);
        let mut sorted = items.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, (0..20).collect::<Vec<_>>());
        assert_ne!(items, sorted);
    }
}
