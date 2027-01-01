//! The local protocol between `oxidrive` and `oxidrived` (docs/client.md, "Local socket"):
//! one request per connection, one line of JSON each way. Private to the two binaries.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt as _, AsyncRead, AsyncReadExt as _, AsyncWrite,
    AsyncWriteExt as _, BufReader,
};

/// The protocol version both sides send in `v`.
pub const VERSION: u32 = 1;
/// The longest line either side accepts, so a stray client can't make the daemon buffer
/// without end. Log answers are capped well below it.
pub const MAX_LINE: u64 = 4 * 1024 * 1024;

/// What the CLI asks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    /// The server and every folder's state.
    Status,
    /// Sync one folder (or all) now.
    Sync {
        /// The folder, or every folder.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        folder: Option<PathBuf>,
        /// Lift the mass-delete brake for this one pass.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        allow_mass_delete: bool,
    },
    /// The last log lines.
    Logs {
        /// How many.
        lines: usize,
    },
    /// Start syncing a folder.
    FolderAdd {
        /// The folder (absolute).
        path: PathBuf,
        /// An existing collection to join, by name; a new collection without it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
    },
    /// Stop syncing a folder; its files stay.
    FolderRemove {
        /// The folder (absolute).
        path: PathBuf,
    },
    /// Create an account on a server from an invite.
    Signup {
        /// The server's origin.
        origin: String,
        /// The invite code.
        invite: String,
        /// The certificate pin, 64 hex digits.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pin: Option<String>,
    },
    /// Join an existing account: the daemon answers with a pairing code.
    Pair {
        /// The server's origin.
        origin: String,
        /// The certificate pin, 64 hex digits.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pin: Option<String>,
    },
    /// Approve another device's pairing code.
    Approve {
        /// The code the other device printed.
        code: String,
        /// The name the new device gets in the device list; a default without it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
    },
    /// The entries directly inside one folder of a synced folder's collection, as of its
    /// last pass (docs/ffi.md, stage 3b).
    List {
        /// The synced folder (absolute).
        folder: PathBuf,
        /// The account path inside its collection, `/`-separated (`/` = the root).
        path: String,
    },
    /// Keep (`keep`) or stop keeping an entry of a synced folder's collection offline on
    /// this device; the root pins the whole collection.
    Pin {
        /// The synced folder (absolute).
        folder: PathBuf,
        /// The account path inside its collection, `/`-separated (`/` = the root).
        path: String,
        /// Pin (`true`) or unpin.
        keep: bool,
    },
    /// Save a file of a synced folder's collection (its last synced version) as the new
    /// local file `local`, without touching the synced folder (docs/ffi.md, stage 3c).
    Download {
        /// The synced folder (absolute).
        folder: PathBuf,
        /// The file's account path inside its collection, `/`-separated.
        path: String,
        /// The new local file (absolute; must not exist yet).
        local: PathBuf,
    },
    /// Add the local file `local` to a synced folder's collection as the new file `path`,
    /// without touching the synced folder (docs/ffi.md, stage 3d); the folder itself gets it
    /// on its next pass, like any other device's upload.
    Upload {
        /// The synced folder (absolute).
        folder: PathBuf,
        /// The local file (absolute).
        local: PathBuf,
        /// The new file's account path inside the collection, `/`-separated; its folder must
        /// exist and the name must be free.
        path: String,
    },
    /// This device's photo backup record for a synced folder's collection (docs/ffi.md,
    /// stage 3e); with `enabled`, turn backup on or off first.
    Backup {
        /// The synced folder (absolute).
        folder: PathBuf,
        /// Turn backup on (`true`) or off; the status only without it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        enabled: Option<bool>,
    },
}

/// What the daemon answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub enum Response {
    /// The request was carried out.
    Done {
        /// One line for the user.
        message: String,
    },
    /// The answer to [`Request::Status`].
    Status(Status),
    /// The answer to [`Request::Logs`].
    Logs {
        /// Oldest first.
        lines: Vec<String>,
    },
    /// The answer to [`Request::Pair`].
    PairCode {
        /// The code to approve on a signed-in device.
        code: String,
    },
    /// The answer to [`Request::List`]: folders first, then files, each by name.
    Entries {
        /// The entries.
        entries: Vec<oxisoft_drive_ffi::Entry>,
    },
    /// The answer to [`Request::Backup`].
    Backup {
        /// The backup record as the app shows it (`waiting` is 0: the daemon keeps no
        /// queue of local photos).
        status: oxisoft_drive_ffi::BackupStatus,
    },
    /// The request failed.
    Error {
        /// Why, for the user.
        message: String,
    },
}

/// The daemon's state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Status {
    /// The server's origin, once signed in.
    pub server: Option<String>,
    /// Whether the event socket is connected.
    pub connected: bool,
    /// Every synced folder.
    pub folders: Vec<FolderStatus>,
}

/// One folder's state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FolderStatus {
    /// The folder.
    pub path: PathBuf,
    /// Its collection, in hex.
    pub collection: String,
    /// What it is doing.
    pub state: FolderState,
    /// When the last pass succeeded, in seconds since the Unix epoch.
    pub last_sync: Option<u64>,
    /// When another trusted device last signed that this folder's head is current, in
    /// seconds since the Unix epoch (DR-136 freshness); `None` = nobody did yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed: Option<u64>,
}

/// What a folder is doing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum FolderState {
    /// Up to date, waiting for a change.
    Idle,
    /// A pass is running.
    Syncing,
    /// The last pass failed; the next try is scheduled.
    Retrying {
        /// Seconds until the next try.
        in_secs: u64,
        /// Why the last pass failed.
        error: String,
    },
    /// The mass-delete brake stopped the pass; `oxidrive sync --allow-mass-delete` lifts it.
    BlockedMassDelete {
        /// How many files the pass would have deleted.
        deletes: u64,
    },
    /// Uploads of file content are paused because storage is full; everything else syncs.
    /// They resume when space comes back (docs/storage-usage.md, section 5).
    Full {
        /// Which storage is full.
        storage: FullStorage,
    },
    /// Syncing stopped because the server serves this device a different chain than another
    /// trusted device signed for (DR-136, docs/head-attestations.md section 4). Files on disk
    /// stay as they are; the halt survives restarts.
    Halted {
        /// The evidence.
        alarm: HaltAlarm,
    },
}

/// The evidence behind [`FolderState::Halted`], in hex for the user and for JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum HaltAlarm {
    /// Another device signed a different hash at a sequence number this device verified.
    Fork {
        /// The attesting device, in hex.
        device: String,
        /// The sequence number both chains have.
        seq: u64,
        /// The hash the other device signed, in hex.
        attested: String,
        /// The hash this device verified, in hex.
        ours: String,
    },
    /// Another device signed a head the server doesn't serve this device.
    Withheld {
        /// The attesting device, in hex.
        device: String,
        /// The sequence number it signed.
        seq: u64,
        /// This device's head (`None` = no commits yet).
        ours: Option<u64>,
    },
}

impl From<oxisoft_drive_core::Alarm> for HaltAlarm {
    fn from(alarm: oxisoft_drive_core::Alarm) -> Self {
        use crate::config::encode_hex;
        match alarm {
            oxisoft_drive_core::Alarm::Fork {
                device,
                seq,
                attested,
                ours,
            } => Self::Fork {
                device: encode_hex(device.as_bytes()),
                seq,
                attested: encode_hex(attested.0.as_bytes()),
                ours: encode_hex(ours.0.as_bytes()),
            },
            oxisoft_drive_core::Alarm::Withheld { device, seq, ours } => Self::Withheld {
                device: encode_hex(device.as_bytes()),
                seq,
                ours,
            },
        }
    }
}

/// Which storage refused an upload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FullStorage {
    /// The account's quota.
    Account,
    /// The server's disk.
    Server,
}

impl From<oxisoft_drive_proto::api::StorageSource> for FullStorage {
    fn from(source: oxisoft_drive_proto::api::StorageSource) -> Self {
        match source {
            oxisoft_drive_proto::api::StorageSource::Account => Self::Account,
            oxisoft_drive_proto::api::StorageSource::Server => Self::Server,
        }
    }
}

/// Why a message couldn't be read.
#[derive(Debug, thiserror::Error)]
pub enum ProtocolError {
    /// The connection failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// The other side closed without a line.
    #[error("the connection closed without an answer")]
    Closed,
    /// The line is longer than [`MAX_LINE`].
    #[error("the message is longer than {MAX_LINE} bytes")]
    TooLong,
    /// The other side speaks another version.
    #[error(
        "the daemon and the command are different versions ({theirs} vs {VERSION}): restart oxidrived"
    )]
    Version {
        /// The version received.
        theirs: u64,
    },
    /// The line isn't a valid message.
    #[error("invalid message: {0}")]
    Invalid(String),
}

/// Writes `message` as one line with the version field.
///
/// # Errors
///
/// The I/O error.
pub async fn write_message<W, M>(writer: &mut W, message: &M) -> Result<(), ProtocolError>
where
    W: AsyncWrite + Unpin,
    M: Serialize,
{
    let mut value =
        serde_json::to_value(message).map_err(|error| ProtocolError::Invalid(error.to_string()))?;
    if let serde_json::Value::Object(map) = &mut value {
        map.insert("v".to_owned(), VERSION.into());
    }
    let mut line = value.to_string();
    line.push('\n');
    writer.write_all(line.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads one line and checks its version before decoding it.
///
/// # Errors
///
/// [`ProtocolError`] for a closed connection, an overlong line, another version or bad JSON.
pub async fn read_message<R, M>(reader: &mut R) -> Result<M, ProtocolError>
where
    R: AsyncBufRead + Unpin,
    M: for<'de> Deserialize<'de>,
{
    let mut line = Vec::new();
    let read = reader
        .take(MAX_LINE + 1)
        .read_until(b'\n', &mut line)
        .await?;
    if read == 0 {
        return Err(ProtocolError::Closed);
    }
    if u64::try_from(line.len()).unwrap_or(u64::MAX) > MAX_LINE {
        return Err(ProtocolError::TooLong);
    }
    let mut value: serde_json::Value =
        serde_json::from_slice(&line).map_err(|error| ProtocolError::Invalid(error.to_string()))?;
    let map = value
        .as_object_mut()
        .ok_or_else(|| ProtocolError::Invalid("not an object".to_owned()))?;
    match map.remove("v") {
        Some(serde_json::Value::Number(v)) if v.as_u64() == Some(u64::from(VERSION)) => {}
        Some(serde_json::Value::Number(v)) => {
            return Err(ProtocolError::Version {
                theirs: v.as_u64().unwrap_or(0),
            });
        }
        _ => return Err(ProtocolError::Invalid("missing version field v".to_owned())),
    }
    serde_json::from_value(value).map_err(|error| ProtocolError::Invalid(error.to_string()))
}

/// The CLI side of one exchange over a connected stream: send `request`, read the answer.
///
/// # Errors
///
/// [`ProtocolError`] if the exchange fails.
pub async fn exchange<S>(stream: S, request: &Request) -> Result<Response, ProtocolError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut stream = BufReader::new(stream);
    write_message(stream.get_mut(), request).await?;
    read_message(&mut stream).await
}

/// The daemon side of one exchange: read the request, answer it with `handle`. A request
/// that can't be read is answered with [`Response::Error`] when the connection still works.
///
/// # Errors
///
/// The I/O error if the answer can't be written.
pub async fn serve_one<S, F, Fut>(stream: S, handle: F) -> Result<(), ProtocolError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce(Request) -> Fut,
    Fut: Future<Output = Response>,
{
    let mut stream = BufReader::new(stream);
    let response = match read_message::<_, Request>(&mut stream).await {
        Ok(request) => handle(request).await,
        Err(ProtocolError::Io(error)) => return Err(error.into()),
        Err(ProtocolError::Closed) => return Ok(()),
        Err(error) => Response::Error {
            message: error.to_string(),
        },
    };
    write_message(stream.get_mut(), &response).await
}

#[cfg(test)]
mod tests {
    use tokio::io::duplex;

    use super::*;

    async fn read_line(text: &[u8]) -> Result<Request, ProtocolError> {
        read_message(&mut BufReader::new(text)).await
    }

    #[tokio::test]
    async fn every_request_round_trips() {
        let requests = [
            Request::Status,
            Request::Sync {
                folder: None,
                allow_mass_delete: false,
            },
            Request::Sync {
                folder: Some("/a".into()),
                allow_mass_delete: true,
            },
            Request::Logs { lines: 100 },
            Request::FolderAdd {
                path: "/a".into(),
                name: Some("docs".into()),
            },
            Request::FolderRemove { path: "/a".into() },
            Request::Signup {
                origin: "https://x".into(),
                invite: "i".into(),
                pin: None,
            },
            Request::Pair {
                origin: "https://x".into(),
                pin: Some("ab".into()),
            },
            Request::Approve {
                code: "c".into(),
                name: None,
            },
            Request::Approve {
                code: "c".into(),
                name: Some("phone".into()),
            },
            Request::List {
                folder: "/a".into(),
                path: "/Photos".into(),
            },
            Request::Pin {
                folder: "/a".into(),
                path: "/".into(),
                keep: true,
            },
            Request::Download {
                folder: "/a".into(),
                path: "/Photos/a.jpg".into(),
                local: "/tmp/a.jpg".into(),
            },
            Request::Upload {
                folder: "/a".into(),
                local: "/tmp/a.jpg".into(),
                path: "/Photos/a.jpg".into(),
            },
            Request::Backup {
                folder: "/a".into(),
                enabled: None,
            },
            Request::Backup {
                folder: "/a".into(),
                enabled: Some(false),
            },
        ];
        for request in requests {
            let mut bytes = Vec::new();
            write_message(&mut bytes, &request).await.unwrap();
            assert_eq!(
                bytes.iter().position(|&b| b == b'\n'),
                Some(bytes.len() - 1)
            );
            assert_eq!(read_line(&bytes).await.unwrap(), request);
        }
    }

    #[tokio::test]
    async fn every_response_round_trips() {
        let responses = [
            Response::Done {
                message: "ok".into(),
            },
            Response::Status(Status {
                server: Some("https://x".into()),
                connected: true,
                folders: vec![FolderStatus {
                    path: "/a".into(),
                    collection: "00".into(),
                    state: FolderState::Retrying {
                        in_secs: 4,
                        error: "offline".into(),
                    },
                    last_sync: Some(1),
                    confirmed: Some(2),
                }],
            }),
            Response::Status(Status {
                server: None,
                connected: false,
                folders: vec![FolderStatus {
                    path: "/b".into(),
                    collection: "01".into(),
                    state: FolderState::Full {
                        storage: FullStorage::Server,
                    },
                    last_sync: None,
                    confirmed: None,
                }],
            }),
            Response::Status(Status {
                server: None,
                connected: false,
                folders: vec![FolderStatus {
                    path: "/c".into(),
                    collection: "02".into(),
                    state: FolderState::Halted {
                        alarm: HaltAlarm::Withheld {
                            device: "ab".into(),
                            seq: 3,
                            ours: Some(2),
                        },
                    },
                    last_sync: None,
                    confirmed: None,
                }],
            }),
            Response::Status(Status::default()),
            Response::Logs {
                lines: vec!["a".into(), "b".into()],
            },
            Response::PairCode { code: "c".into() },
            Response::Entries {
                entries: vec![oxisoft_drive_ffi::Entry {
                    name: "a.jpg".into(),
                    kind: oxisoft_drive_ffi::EntryKind::File,
                    size: 3,
                    modified: 1_798_761_600,
                    offline: true,
                }],
            },
            Response::Entries { entries: vec![] },
            Response::Backup {
                status: oxisoft_drive_ffi::BackupStatus {
                    enabled: true,
                    waiting: 0,
                    in_inbox: 2,
                    last_upload: Some(1_798_761_600),
                },
            },
            Response::Error {
                message: "no".into(),
            },
        ];
        for response in responses {
            let mut bytes = Vec::new();
            write_message(&mut bytes, &response).await.unwrap();
            let back: Response = read_message(&mut BufReader::new(&bytes[..])).await.unwrap();
            assert_eq!(back, response);
        }
    }

    #[tokio::test]
    async fn the_wire_form_is_the_documented_one() {
        let mut bytes = Vec::new();
        write_message(&mut bytes, &Request::Status).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value, serde_json::json!({"v": 1, "cmd": "status"}));
        assert_eq!(
            read_line(b"{\"cmd\":\"status\",\"v\":1}\n").await.unwrap(),
            Request::Status
        );
    }

    #[tokio::test]
    async fn refuses_bad_lines_with_a_clear_reason() {
        assert!(matches!(read_line(b"").await, Err(ProtocolError::Closed)));
        assert!(matches!(
            read_line(b"{\"v\":2,\"cmd\":\"status\"}\n").await,
            Err(ProtocolError::Version { theirs: 2 })
        ));
        let version = read_line(b"{\"v\":2,\"cmd\":\"status\"}\n")
            .await
            .unwrap_err()
            .to_string();
        assert!(version.contains("restart oxidrived"), "{version}");
        for bad in [
            &b"{\"cmd\":\"status\"}\n"[..],
            b"{\"v\":\"1\",\"cmd\":\"status\"}\n",
            b"[1]\n",
            b"not json\n",
            b"{\"v\":1,\"cmd\":\"reboot\"}\n",
            b"{\"v\":1,\"cmd\":\"logs\",\"lines\":1,\"extra\":1}\n",
        ] {
            assert!(
                matches!(read_line(bad).await, Err(ProtocolError::Invalid(_))),
                "{bad:?}"
            );
        }
        let long = vec![b' '; usize::try_from(MAX_LINE).unwrap() + 10];
        assert!(matches!(
            read_line(&long).await,
            Err(ProtocolError::TooLong)
        ));
        // Exactly MAX_LINE bytes is still read (and then fails only as JSON).
        let mut edge = vec![b' '; usize::try_from(MAX_LINE).unwrap() - 1];
        edge.push(b'\n');
        assert!(matches!(
            read_line(&edge).await,
            Err(ProtocolError::Invalid(_))
        ));
    }

    #[tokio::test]
    async fn exchange_and_serve_one_talk_to_each_other() {
        let (client, server) = duplex(1024);
        let daemon = tokio::spawn(serve_one(server, |request| async move {
            assert_eq!(request, Request::Logs { lines: 3 });
            Response::Logs {
                lines: vec!["x".into()],
            }
        }));
        let answer = exchange(client, &Request::Logs { lines: 3 }).await.unwrap();
        assert_eq!(
            answer,
            Response::Logs {
                lines: vec!["x".into()]
            }
        );
        daemon.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn serve_one_answers_a_bad_request_with_an_error() {
        let (client, server) = duplex(1024);
        let daemon = tokio::spawn(serve_one(server, |_| async { unreachable!("not called") }));
        let mut client = BufReader::new(client);
        client
            .get_mut()
            .write_all(b"{\"v\":1,\"cmd\":\"nope\"}\n")
            .await
            .unwrap();
        let answer: Response = read_message(&mut client).await.unwrap();
        assert!(matches!(answer, Response::Error { .. }), "{answer:?}");
        daemon.await.unwrap().unwrap();
        // A client that hangs up without asking is not an error.
        let (client, server) = duplex(64);
        drop(client);
        serve_one(server, |_| async { unreachable!("not called") })
            .await
            .unwrap();
    }
}
