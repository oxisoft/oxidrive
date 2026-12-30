//! The plaintext scanner: a server must never hold a file name or file content in clear.

use std::fmt;
use std::path::{Path, PathBuf};

/// One needle found in clear.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// The file (or directory) holding it.
    pub path: PathBuf,
    /// The needle, lossily as text.
    pub needle: String,
    /// Where: in the entry's name, or at this byte offset of its content.
    pub at: Place,
}

/// Where a needle was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// In the file or directory name.
    Name,
    /// In the file's bytes, at this offset.
    Content(usize),
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.at {
            Place::Name => write!(f, "{:?} in the name {}", self.needle, self.path.display()),
            Place::Content(offset) => write!(
                f,
                "{:?} in {} at byte {offset}",
                self.needle,
                self.path.display()
            ),
        }
    }
}

/// Walks `dir` (symlinks are not followed) and returns every place a needle appears in
/// clear: entry names below `dir` and file bytes. Empty needles are ignored.
///
/// # Errors
///
/// A directory or file that can't be read.
pub fn find_plaintext(dir: &Path, needles: &[&[u8]]) -> std::io::Result<Vec<Finding>> {
    let needles: Vec<&[u8]> = needles.iter().copied().filter(|n| !n.is_empty()).collect();
    let mut findings = Vec::new();
    let mut pending = vec![dir.to_owned()];
    while let Some(current) = pending.pop() {
        let mut entries = std::fs::read_dir(&current)?.collect::<Result<Vec<_>, _>>()?;
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for entry in entries {
            let path = entry.path();
            let name = entry.file_name();
            let name = name.as_encoded_bytes();
            for needle in &needles {
                if position(name, needle).is_some() {
                    findings.push(Finding {
                        path: path.clone(),
                        needle: String::from_utf8_lossy(needle).into_owned(),
                        at: Place::Name,
                    });
                }
            }
            let kind = entry.file_type()?;
            if kind.is_dir() {
                pending.push(path);
            } else if kind.is_file() {
                let bytes = std::fs::read(&path)?;
                for needle in &needles {
                    if let Some(offset) = position(&bytes, needle) {
                        findings.push(Finding {
                            path: path.clone(),
                            needle: String::from_utf8_lossy(needle).into_owned(),
                            at: Place::Content(offset),
                        });
                    }
                }
            }
        }
    }
    Ok(findings)
}

/// The first offset of `needle` in `haystack`.
fn position(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_clean_dir_passes() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("blobs")).unwrap();
        std::fs::write(dir.path().join("blobs").join("ab12"), [0u8, 1, 2, 250]).unwrap();
        std::fs::write(dir.path().join("db.sqlite"), b"SQLite format 3\0...").unwrap();
        let found = find_plaintext(dir.path(), &[b"holiday.jpg", b"secret marker", b""]).unwrap();
        assert_eq!(found, []);
    }

    #[test]
    fn a_planted_needle_is_found_in_content_and_names() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("a").join("b");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(nested.join("page"), b"\0\0xx secret marker yy").unwrap();
        std::fs::create_dir(dir.path().join("holiday.jpg-dir")).unwrap();
        let found = find_plaintext(dir.path(), &[b"holiday.jpg", b"secret marker"]).unwrap();
        assert_eq!(
            found,
            [
                Finding {
                    path: dir.path().join("holiday.jpg-dir"),
                    needle: "holiday.jpg".to_owned(),
                    at: Place::Name,
                },
                Finding {
                    path: nested.join("page"),
                    needle: "secret marker".to_owned(),
                    at: Place::Content(5),
                },
            ]
        );
        assert_eq!(
            found[1].to_string(),
            format!(
                "\"secret marker\" in {} at byte 5",
                nested.join("page").display()
            )
        );
        assert!(found[0].to_string().contains("in the name"), "{}", found[0]);
    }

    #[test]
    fn a_missing_dir_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        assert!(find_plaintext(&dir.path().join("none"), &[b"x"]).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("f"), b"secret marker").unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("link")).unwrap();
        assert_eq!(find_plaintext(dir.path(), &[b"secret marker"]).unwrap(), []);
    }
}
