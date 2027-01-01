//! The client config file and the platform directories (docs/client.md, "Config and
//! state"). One TOML file, written only by the daemon and always atomically, so a reader
//! never sees half a file.

use std::collections::HashSet;
use std::ffi::OsString;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use oxisoft_drive_proto::{CollectionId, ID_LEN};
use serde::{Deserialize, Serialize};

/// The environment variable that replaces the config file's path (as `--config` does).
pub const CONFIG_VAR: &str = "OXIDRIVE_CONFIG";
/// The config file's name inside the config directory.
pub const FILE_NAME: &str = "client.toml";
/// The application's directory name inside the platform directories.
const APP_DIR: &str = "oxidrive";

/// The client's configuration: which server, how to trust it, which folders to sync.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Config {
    /// The server, once this device has signed up or paired.
    pub server: Option<Server>,
    /// The synced folders, in the order they were added.
    pub folders: Vec<Folder>,
}

/// The server this device syncs with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    /// The server's public origin, e.g. `https://drive.example.org`.
    pub origin: String,
    /// The SHA-256 of the server certificate's public key, if it is pinned instead of
    /// checked against the system's certificate authorities.
    pub pin: Option<[u8; 32]>,
}

/// One synced folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Folder {
    /// The folder on this device (absolute).
    pub path: PathBuf,
    /// The collection it syncs.
    pub collection: CollectionId,
}

/// Why a config file was refused or couldn't be written.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The file couldn't be read or written.
    #[error("{}: {source}", path.display())]
    Io {
        /// The file.
        path: PathBuf,
        /// What went wrong.
        source: std::io::Error,
    },
    /// The file is wrong.
    #[error("{}: {message}", path.display())]
    Invalid {
        /// The file.
        path: PathBuf,
        /// What is wrong, with the line when the TOML parser knows it.
        message: String,
    },
}

impl Config {
    /// Reads the file at `path`; a missing file is an empty config (a fresh device).
    ///
    /// # Errors
    ///
    /// [`ConfigError`] if the file can't be read or isn't valid.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::parse(&text, path),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(source) => Err(ConfigError::Io {
                path: path.to_path_buf(),
                source,
            }),
        }
    }

    /// Validates config `text` read from `path` (the path is only for messages).
    ///
    /// # Errors
    ///
    /// [`ConfigError::Invalid`] with the reason of the first problem.
    pub fn parse(text: &str, path: &Path) -> Result<Self, ConfigError> {
        let invalid = |message: String| ConfigError::Invalid {
            path: path.to_path_buf(),
            message,
        };
        let file: File = toml::from_str(text).map_err(|error| {
            let line = error
                .span()
                .map(|span| text[..span.start].matches('\n').count() + 1);
            let message = error.message().to_owned();
            invalid(match line {
                Some(line) => format!("line {line}: {message}"),
                None => message,
            })
        })?;
        let server = match file.server {
            Some(server) => {
                check_origin(&server.origin).map_err(invalid)?;
                let pin = server
                    .pin
                    .as_deref()
                    .map(|hex| decode_hex::<32>(hex).ok_or("server.pin: expected 64 hex digits"))
                    .transpose()
                    .map_err(|message| invalid(message.to_owned()))?;
                Some(Server {
                    origin: server.origin,
                    pin,
                })
            }
            None => None,
        };
        let mut seen_paths = HashSet::new();
        let mut seen_collections = HashSet::new();
        let mut folders = Vec::with_capacity(file.folder.len());
        for folder in file.folder {
            if !folder.path.is_absolute() {
                return Err(invalid(format!(
                    "folder {}: the path must be absolute",
                    folder.path.display()
                )));
            }
            let collection = decode_hex::<ID_LEN>(&folder.collection)
                .map(CollectionId::from_bytes)
                .ok_or_else(|| {
                    invalid(format!(
                        "folder {}: collection: expected {} hex digits",
                        folder.path.display(),
                        ID_LEN * 2
                    ))
                })?;
            if !seen_paths.insert(folder.path.clone()) {
                return Err(invalid(format!(
                    "folder {}: listed twice",
                    folder.path.display()
                )));
            }
            if !seen_collections.insert(collection) {
                return Err(invalid(format!(
                    "folder {}: its collection is already synced to another folder",
                    folder.path.display()
                )));
            }
            folders.push(Folder {
                path: folder.path,
                collection,
            });
        }
        if !folders.is_empty() && server.is_none() {
            return Err(invalid(
                "folders are listed but no [server] is set".to_owned(),
            ));
        }
        Ok(Self { server, folders })
    }

    /// The file's text.
    ///
    /// # Panics
    ///
    /// Never: the file shape is plain strings and tables, which TOML always encodes.
    #[must_use]
    pub fn to_toml(&self) -> String {
        let file = File {
            server: self.server.as_ref().map(|server| ServerSection {
                origin: server.origin.clone(),
                pin: server.pin.as_ref().map(|pin| encode_hex(pin)),
            }),
            folder: self
                .folders
                .iter()
                .map(|folder| FolderSection {
                    path: folder.path.clone(),
                    collection: encode_hex(folder.collection.as_bytes()),
                })
                .collect(),
        };
        let body = toml::to_string(&file).unwrap_or_default();
        format!(
            "# Written by oxidrived. Change it with the oxidrive command while the daemon runs.\n\n{body}"
        )
    }

    /// Writes the file atomically: a temporary file next to it, synced, then renamed over
    /// it, so a crash leaves either the old or the new file. Creates the directory.
    ///
    /// # Errors
    ///
    /// [`ConfigError::Io`] if the file can't be written.
    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        let io = |source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        };
        let dir = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        create_private_dir(dir).map_err(io)?;
        let mut file = tempfile::NamedTempFile::new_in(dir).map_err(io)?;
        file.write_all(self.to_toml().as_bytes()).map_err(io)?;
        file.as_file().sync_all().map_err(io)?;
        file.persist(path).map_err(|error| io(error.error))?;
        Ok(())
    }

    /// The folder synced at `path`, if any.
    #[must_use]
    pub fn folder(&self, path: &Path) -> Option<&Folder> {
        self.folders.iter().find(|folder| folder.path == path)
    }
}

/// Where the daemon keeps its files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    /// The config file.
    pub config: PathBuf,
    /// The indexes (one SQLite file per collection) and offline pins (one `.pins` file per
    /// collection).
    pub data: PathBuf,
    /// The local socket (a named pipe's name on Windows).
    pub socket: PathBuf,
}

impl Paths {
    /// The platform's directories from this process's environment; `config` (from
    /// `--config`) wins over `OXIDRIVE_CONFIG`, which wins over the platform default.
    ///
    /// # Errors
    ///
    /// A message if neither the override nor the home directory is known.
    pub fn from_env(config: Option<PathBuf>) -> Result<Self, String> {
        Self::resolve(config, |name| std::env::var_os(name))
    }

    /// As [`Paths::from_env`], with the environment given as a lookup (for tests).
    ///
    /// # Errors
    ///
    /// A message if neither the override nor the home directory is known.
    pub fn resolve(
        config: Option<PathBuf>,
        env: impl Fn(&str) -> Option<OsString>,
    ) -> Result<Self, String> {
        let var = |name: &str| {
            env(name)
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
        };
        let platform = Platform::current();
        let home = var(platform.home_var());
        let base = |own: Option<PathBuf>, under_home: &[&str]| {
            own.or_else(|| {
                home.as_ref()
                    .map(|home| under_home.iter().fold(home.clone(), |p, part| p.join(part)))
            })
            .map(|dir| dir.join(APP_DIR))
            .ok_or_else(|| {
                format!(
                    "can't find the home directory: set {} or use --config",
                    platform.home_var()
                )
            })
        };
        let (config_dir, data_dir) = match platform {
            Platform::Linux => (
                base(var("XDG_CONFIG_HOME"), &[".config"]),
                base(var("XDG_DATA_HOME"), &[".local", "share"]),
            ),
            Platform::MacOs => {
                let dir = base(None, &["Library", "Application Support"]);
                (dir.clone(), dir)
            }
            Platform::Windows => (base(var("APPDATA"), &[]), base(var("LOCALAPPDATA"), &[])),
        };
        let config = config.or_else(|| var(CONFIG_VAR));
        let config = match config {
            Some(config) => config,
            None => config_dir?.join(FILE_NAME),
        };
        let data = data_dir?;
        let socket = match platform {
            Platform::Linux => var("XDG_RUNTIME_DIR").map_or_else(
                || data.join("daemon.sock"),
                |run| run.join(APP_DIR).join("daemon.sock"),
            ),
            Platform::MacOs => data.join("daemon.sock"),
            Platform::Windows => {
                let user =
                    env("USERNAME").map_or_default(|name| name.to_string_lossy().into_owned());
                PathBuf::from(format!(r"\\.\pipe\oxidrive-{user}"))
            }
        };
        Ok(Self {
            config,
            data,
            socket,
        })
    }

    /// The index file of `collection`.
    #[must_use]
    pub fn index(&self, collection: &CollectionId) -> PathBuf {
        self.data
            .join(format!("{}.sqlite", encode_hex(collection.as_bytes())))
    }
}

/// Creates `dir` (and its parents) readable only by this user.
///
/// # Errors
///
/// The I/O error.
pub fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder.create(dir)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Platform {
    Linux,
    MacOs,
    Windows,
}

impl Platform {
    const fn current() -> Self {
        if cfg!(windows) {
            Self::Windows
        } else if cfg!(target_os = "macos") {
            Self::MacOs
        } else {
            Self::Linux
        }
    }

    const fn home_var(self) -> &'static str {
        match self {
            Self::Windows => "USERPROFILE",
            Self::Linux | Self::MacOs => "HOME",
        }
    }
}

fn check_origin(origin: &str) -> Result<(), String> {
    let rest = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))
        .ok_or_else(|| format!("server.origin {origin:?}: must start with https:// or http://"))?;
    if rest.is_empty() || rest.contains('/') || rest.contains(char::is_whitespace) {
        return Err(format!(
            "server.origin {origin:?}: scheme and host only, no path"
        ));
    }
    Ok(())
}

/// Lower-case hex.
#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

/// Exactly `N` bytes written as `2 * N` hex digits (either case).
#[must_use]
pub fn decode_hex<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let digits = hex.as_bytes();
    if digits.len() != N * 2 {
        return None;
    }
    let mut out = [0; N];
    let digit = |d: u8| {
        char::from(d)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    };
    for (byte, [high, low]) in out.iter_mut().zip(digits.as_chunks::<2>().0) {
        // Digit by digit: `from_str_radix` would also take a sign ("+0").
        *byte = digit(*high)? << 4 | digit(*low)?;
    }
    Some(out)
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    server: Option<ServerSection>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    folder: Vec<FolderSection>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerSection {
    origin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pin: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FolderSection {
    path: PathBuf,
    collection: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORIGIN: &str = "https://drive.example.org";

    fn abs(path: &str) -> PathBuf {
        if cfg!(windows) {
            PathBuf::from(format!(r"C:\{path}"))
        } else {
            PathBuf::from(format!("/{path}"))
        }
    }

    fn sample() -> Config {
        Config {
            server: Some(Server {
                origin: ORIGIN.to_owned(),
                pin: Some([0xab; 32]),
            }),
            folders: vec![
                Folder {
                    path: abs("home/me/Documents"),
                    collection: CollectionId::from_bytes([1; ID_LEN]),
                },
                Folder {
                    path: abs("home/me/Photos"),
                    collection: CollectionId::from_bytes([2; ID_LEN]),
                },
            ],
        }
    }

    fn parse(text: &str) -> Result<Config, String> {
        Config::parse(text, Path::new("client.toml")).map_err(|error| error.to_string())
    }

    #[test]
    fn round_trips_through_toml() {
        let config = sample();
        assert_eq!(parse(&config.to_toml()).unwrap(), config);
    }

    #[test]
    fn empty_text_is_a_fresh_device() {
        assert_eq!(parse("").unwrap(), Config::default());
        assert_eq!(
            parse(&Config::default().to_toml()).unwrap(),
            Config::default()
        );
    }

    #[test]
    fn missing_file_is_a_fresh_device_and_save_then_load_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join(FILE_NAME);
        assert_eq!(Config::load(&path).unwrap(), Config::default());
        let config = sample();
        config.save(&path).unwrap();
        assert_eq!(Config::load(&path).unwrap(), config);
        // Saving again replaces the file and leaves no temporary file behind.
        Config::default().save(&path).unwrap();
        assert_eq!(Config::load(&path).unwrap(), Config::default());
        let names: Vec<_> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, [FILE_NAME]);
    }

    #[cfg(unix)]
    #[test]
    fn save_creates_a_private_directory() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("oxidrive").join(FILE_NAME);
        Config::default().save(&path).unwrap();
        let mode = std::fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
    }

    #[test]
    fn refuses_bad_files_with_the_reason() {
        let folder = |path: &str, collection: &str| {
            format!(
                "[server]\norigin = \"{ORIGIN}\"\n[[folder]]\npath = {path:?}\ncollection = \"{collection}\"\n"
            )
        };
        let good_id = "01".repeat(ID_LEN);
        let docs = abs("docs").display().to_string();
        let cases = [
            (
                "[server]\norigin = \"ftp://x\"\n".to_owned(),
                "must start with https://",
            ),
            (format!("[server]\norigin = \"{ORIGIN}/path\"\n"), "no path"),
            (
                format!("[server]\norigin = \"{ORIGIN}\"\npin = \"abc\"\n"),
                "64 hex digits",
            ),
            (
                "[server]\norigin = \"https://x\"\ncolour = 1\n".to_owned(),
                "line 3",
            ),
            (folder("relative/docs", &good_id), "must be absolute"),
            (folder(&docs, "zz"), "hex digits"),
            (
                format!("[[folder]]\npath = {docs:?}\ncollection = \"{good_id}\"\n"),
                "no [server]",
            ),
            (
                folder(&docs, &good_id)
                    + &format!(
                        "[[folder]]\npath = {docs:?}\ncollection = \"{}\"\n",
                        "02".repeat(ID_LEN)
                    ),
                "listed twice",
            ),
            (
                folder(&docs, &good_id)
                    + &format!(
                        "[[folder]]\npath = {:?}\ncollection = \"{good_id}\"\n",
                        abs("other").display().to_string()
                    ),
                "already synced",
            ),
        ];
        for (text, expected) in cases {
            let error = parse(&text).unwrap_err();
            assert!(
                error.contains(expected),
                "{text}\n=> {error}\n(expected {expected:?})"
            );
        }
    }

    #[test]
    fn hex_round_trips_and_rejects_bad_input() {
        let bytes = [0x00, 0x7f, 0xff, 0x10];
        assert_eq!(encode_hex(&bytes), "007fff10");
        assert_eq!(decode_hex::<4>("007FFF10"), Some(bytes));
        assert_eq!(decode_hex::<4>("007fff1"), None);
        assert_eq!(decode_hex::<4>("007fff1g"), None);
        assert_eq!(decode_hex::<4>("+07fff10"), None);
        assert_eq!(decode_hex::<2>("é1"), None);
    }

    #[test]
    fn folder_finds_by_path() {
        let config = sample();
        assert_eq!(
            config.folder(&abs("home/me/Photos")).map(|f| f.collection),
            Some(CollectionId::from_bytes([2; ID_LEN]))
        );
        assert!(config.folder(&abs("elsewhere")).is_none());
    }

    #[test]
    fn paths_follow_the_platform_and_the_overrides() {
        let env = |vars: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                vars.iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| OsString::from(value))
            }
        };
        let home_only =
            Paths::resolve(None, env(&[("HOME", "/h"), ("USERPROFILE", "/h")])).unwrap();
        let overridden = Paths::resolve(
            Some(PathBuf::from("/x/flag.toml")),
            env(&[
                ("HOME", "/h"),
                ("USERPROFILE", "/h"),
                (CONFIG_VAR, "/x/env.toml"),
            ]),
        )
        .unwrap();
        assert_eq!(overridden.config, PathBuf::from("/x/flag.toml"));
        let from_var = Paths::resolve(
            None,
            env(&[
                ("HOME", "/h"),
                ("USERPROFILE", "/h"),
                (CONFIG_VAR, "/x/env.toml"),
            ]),
        )
        .unwrap();
        assert_eq!(from_var.config, PathBuf::from("/x/env.toml"));
        assert!(Paths::resolve(None, env(&[])).is_err());
        // An override alone doesn't tell where the data lives.
        assert!(Paths::resolve(Some(PathBuf::from("/x/c.toml")), env(&[])).is_err());
        let id = CollectionId::from_bytes([0xcd; ID_LEN]);
        assert_eq!(
            home_only.index(&id).file_name().unwrap(),
            format!("{}.sqlite", "cd".repeat(ID_LEN)).as_str()
        );
        match Platform::current() {
            Platform::Linux => {
                assert_eq!(
                    home_only.config,
                    PathBuf::from("/h/.config/oxidrive/client.toml")
                );
                assert_eq!(home_only.data, PathBuf::from("/h/.local/share/oxidrive"));
                assert_eq!(
                    home_only.socket,
                    PathBuf::from("/h/.local/share/oxidrive/daemon.sock")
                );
                let xdg = Paths::resolve(
                    None,
                    env(&[
                        ("HOME", "/h"),
                        ("XDG_CONFIG_HOME", "/c"),
                        ("XDG_DATA_HOME", "/d"),
                        ("XDG_RUNTIME_DIR", "/run/user/1000"),
                    ]),
                )
                .unwrap();
                assert_eq!(xdg.config, PathBuf::from("/c/oxidrive/client.toml"));
                assert_eq!(xdg.data, PathBuf::from("/d/oxidrive"));
                assert_eq!(
                    xdg.socket,
                    PathBuf::from("/run/user/1000/oxidrive/daemon.sock")
                );
            }
            Platform::MacOs => {
                let dir = PathBuf::from("/h/Library/Application Support/oxidrive");
                assert_eq!(home_only.config, dir.join(FILE_NAME));
                assert_eq!(home_only.socket, dir.join("daemon.sock"));
            }
            Platform::Windows => {
                let named = Paths::resolve(
                    None,
                    env(&[
                        ("APPDATA", "/a"),
                        ("LOCALAPPDATA", "/l"),
                        ("USERNAME", "me"),
                    ]),
                )
                .unwrap();
                assert_eq!(named.config, PathBuf::from("/a/oxidrive/client.toml"));
                assert_eq!(named.data, PathBuf::from("/l/oxidrive"));
                assert_eq!(named.socket, PathBuf::from(r"\\.\pipe\oxidrive-me"));
            }
        }
    }
}
