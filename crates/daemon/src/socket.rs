//! The local socket between `oxidrive` and `oxidrived` (docs/client.md, "Local socket"):
//! a Unix domain socket on Linux and macOS, a named pipe on Windows. The socket's 0700
//! directory and its 0600 mode are the access control; a Windows pipe takes the default ACL
//! (the creating user and SYSTEM) and refuses remote clients.

use std::io;
use std::path::{Path, PathBuf};

/// Why the daemon could not take the socket.
#[derive(Debug, thiserror::Error)]
pub enum BindError {
    /// Another daemon answers on it.
    #[error("another oxidrived is already running on {0}")]
    InUse(PathBuf),
    /// The socket could not be created.
    #[error("cannot listen on {path}: {source}")]
    Io {
        /// The socket.
        path: PathBuf,
        /// The cause.
        source: io::Error,
    },
}

impl BindError {
    fn io(path: &Path, source: io::Error) -> Self {
        Self::Io {
            path: path.to_owned(),
            source,
        }
    }
}

/// The message for a CLI that finds no daemon on `path`.
#[must_use]
pub fn not_running(path: &Path, error: &io::Error) -> String {
    format!(
        "oxidrived is not running ({}: {error}); start it with `oxidrived` or its service",
        path.display()
    )
}

#[cfg(unix)]
pub use unix::{Listener, Stream, connect};
#[cfg(windows)]
pub use windows::{Listener, Stream, connect};

#[cfg(unix)]
mod unix {
    use std::io;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};

    use tokio::net::{UnixListener, UnixStream};

    use super::BindError;
    use crate::config::create_private_dir;

    /// One connection.
    pub type Stream = UnixStream;

    /// The daemon's end: removes its socket file when dropped.
    #[derive(Debug)]
    pub struct Listener {
        inner: UnixListener,
        path: PathBuf,
    }

    impl Listener {
        /// Listens on `path`: creates its directory (0700), replaces a stale socket left by
        /// a daemon that died, refuses when a live daemon answers, and sets the socket to 0600.
        ///
        /// # Errors
        ///
        /// [`BindError::InUse`] for a live daemon, [`BindError::Io`] otherwise.
        pub async fn bind(path: &Path) -> Result<Self, BindError> {
            if let Some(dir) = path.parent() {
                create_private_dir(dir).map_err(|error| BindError::io(path, error))?;
            }
            match std::fs::symlink_metadata(path) {
                Ok(_) => {
                    if UnixStream::connect(path).await.is_ok() {
                        return Err(BindError::InUse(path.to_owned()));
                    }
                    std::fs::remove_file(path).map_err(|error| BindError::io(path, error))?;
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(BindError::io(path, error)),
            }
            let inner = UnixListener::bind(path).map_err(|error| BindError::io(path, error))?;
            let listener = Self {
                inner,
                path: path.to_owned(),
            };
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .map_err(|error| BindError::io(path, error))?;
            Ok(listener)
        }

        /// The next connection.
        ///
        /// # Errors
        ///
        /// The I/O error.
        pub async fn accept(&mut self) -> io::Result<Stream> {
            let (stream, _) = self.inner.accept().await?;
            Ok(stream)
        }
    }

    impl Drop for Listener {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    /// Connects the CLI to the daemon.
    ///
    /// # Errors
    ///
    /// The I/O error (`NotFound` / `ConnectionRefused` = no daemon).
    pub async fn connect(path: &Path) -> io::Result<Stream> {
        UnixStream::connect(path).await
    }
}

#[cfg(windows)]
mod windows {
    use std::io;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use tokio::net::windows::named_pipe::{
        ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
    };

    use super::BindError;

    /// `ERROR_PIPE_BUSY`: every instance is taken, wait for the next.
    const PIPE_BUSY: i32 = 231;
    /// `ERROR_ACCESS_DENIED`: on a first instance, another process owns the name.
    const ACCESS_DENIED: i32 = 5;

    /// One connection (either end).
    #[derive(Debug)]
    pub enum Stream {
        /// The daemon's end.
        Server(NamedPipeServer),
        /// The CLI's end.
        Client(NamedPipeClient),
    }

    macro_rules! delegate {
        ($self:ident, $pipe:ident => $call:expr) => {
            match $self.get_mut() {
                Stream::Server($pipe) => $call,
                Stream::Client($pipe) => $call,
            }
        };
    }

    impl tokio::io::AsyncRead for Stream {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            delegate!(self, pipe => std::pin::Pin::new(pipe).poll_read(cx, buf))
        }
    }

    impl tokio::io::AsyncWrite for Stream {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            delegate!(self, pipe => std::pin::Pin::new(pipe).poll_write(cx, buf))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            delegate!(self, pipe => std::pin::Pin::new(pipe).poll_flush(cx))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            delegate!(self, pipe => std::pin::Pin::new(pipe).poll_shutdown(cx))
        }
    }

    /// The daemon's end: always one instance waiting for the next client.
    #[derive(Debug)]
    pub struct Listener {
        next: NamedPipeServer,
        name: PathBuf,
    }

    impl Listener {
        /// Creates the pipe's first instance; refuses when another daemon owns the name.
        ///
        /// # Errors
        ///
        /// [`BindError::InUse`] for a live daemon, [`BindError::Io`] otherwise.
        #[expect(clippy::unused_async, reason = "same signature as the Unix listener")]
        pub async fn bind(path: &Path) -> Result<Self, BindError> {
            let next = ServerOptions::new()
                .first_pipe_instance(true)
                .reject_remote_clients(true)
                .create(path)
                .map_err(|error| {
                    if error.raw_os_error() == Some(ACCESS_DENIED) {
                        BindError::InUse(path.to_owned())
                    } else {
                        BindError::io(path, error)
                    }
                })?;
            Ok(Self {
                next,
                name: path.to_owned(),
            })
        }

        /// The next connection.
        ///
        /// # Errors
        ///
        /// The I/O error.
        pub async fn accept(&mut self) -> io::Result<Stream> {
            self.next.connect().await?;
            let fresh = ServerOptions::new()
                .reject_remote_clients(true)
                .create(&self.name)?;
            Ok(Stream::Server(std::mem::replace(&mut self.next, fresh)))
        }
    }

    /// Connects the CLI to the daemon, waiting up to 5 s while every instance is busy.
    ///
    /// # Errors
    ///
    /// The I/O error (`NotFound` = no daemon).
    pub async fn connect(path: &Path) -> io::Result<Stream> {
        let mut tries = 0;
        loop {
            match ClientOptions::new().open(path) {
                Ok(client) => return Ok(Stream::Client(client)),
                Err(error) if error.raw_os_error() == Some(PIPE_BUSY) && tries < 100 => {
                    tries += 1;
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(error) => return Err(error),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{self, Request, Response};

    fn socket_path(dir: &Path) -> PathBuf {
        #[cfg(unix)]
        {
            dir.join("run").join("daemon.sock")
        }
        #[cfg(windows)]
        {
            let unique = dir.file_name().unwrap().to_string_lossy().into_owned();
            PathBuf::from(format!(r"\\.\pipe\oxidrive-test-{unique}"))
        }
    }

    async fn answer_one(listener: &mut Listener) {
        let stream = listener.accept().await.unwrap();
        ipc::serve_one(stream, |request| async move {
            Response::Done {
                message: format!("{request:?}"),
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn a_client_reaches_the_daemon_twice() {
        let dir = tempfile::tempdir().unwrap();
        let path = socket_path(dir.path());
        let mut listener = Listener::bind(&path).await.unwrap();
        for _ in 0..2 {
            let server = answer_one(&mut listener);
            let client = async {
                let stream = connect(&path).await.unwrap();
                ipc::exchange(stream, &Request::Status).await.unwrap()
            };
            let ((), response) = tokio::join!(server, client);
            assert_eq!(
                response,
                Response::Done {
                    message: "Status".to_owned()
                }
            );
        }
    }

    #[tokio::test]
    async fn a_second_daemon_is_refused_and_no_daemon_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = socket_path(dir.path());
        assert!(connect(&path).await.is_err(), "nothing listens yet");
        let first = Listener::bind(&path).await.unwrap();
        assert!(matches!(
            Listener::bind(&path).await,
            Err(BindError::InUse(taken)) if taken == path
        ));
        drop(first);
        #[cfg(unix)]
        assert!(!path.exists(), "the socket file goes with the listener");
        drop(Listener::bind(&path).await.unwrap());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_stale_socket_is_replaced_and_the_socket_is_private() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let path = socket_path(dir.path());
        crate::config::create_private_dir(path.parent().unwrap()).unwrap();
        // A socket file nobody listens on, as a killed daemon leaves it.
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
        assert!(path.exists());
        let _listener = Listener::bind(&path).await.unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(path.parent().unwrap()), 0o700);
    }

    #[test]
    fn not_running_names_the_socket_and_the_fix() {
        let message = not_running(
            Path::new("/run/x.sock"),
            &io::Error::from(io::ErrorKind::NotFound),
        );
        assert!(message.contains("/run/x.sock"), "{message}");
        assert!(message.contains("start it"), "{message}");
    }
}
