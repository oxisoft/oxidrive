//! [`Events`]: the server's event socket (server API §7), followed in a task that reconnects
//! with backoff and says when it is connected, so the daemon knows when to poll instead.

use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt as _;
use oxisoft_drive_proto::api::Event;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_tungstenite::Connector;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::tungstenite::http::HeaderValue;

use super::{ApiError, Session, client_config, decode};

/// The first wait after a lost connection; it doubles up to [`MAX_BACKOFF`].
const FIRST_BACKOFF: Duration = Duration::from_secs(1);
/// The longest wait between reconnection attempts.
const MAX_BACKOFF: Duration = Duration::from_mins(1);

/// What the event socket reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notice {
    /// Connected: events arrive from now on.
    Connected,
    /// The connection is gone (with the reason); it is retried, and meanwhile the daemon
    /// should poll.
    Disconnected(String),
    /// An event.
    Event(Event),
}

/// The event socket of a session, followed in the background until dropped.
#[derive(Debug)]
pub struct Events {
    notices: mpsc::Receiver<Notice>,
    task: JoinHandle<()>,
}

impl Events {
    /// Starts following the event socket. Needs a tokio runtime.
    #[must_use]
    pub fn start(session: Arc<Session>) -> Self {
        let (sender, notices) = mpsc::channel(64);
        let task = tokio::spawn(follow(session, sender));
        Self { notices, task }
    }

    /// The next notice; `None` once the task ended.
    pub async fn next(&mut self) -> Option<Notice> {
        self.notices.recv().await
    }
}

impl Drop for Events {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn follow(session: Arc<Session>, sender: mpsc::Sender<Notice>) {
    let mut backoff = FIRST_BACKOFF;
    loop {
        let reason = match connect_and_read(&session, &sender, &mut backoff).await {
            Ok(Closed::ByServer) => "closed by the server".to_owned(),
            Ok(Closed::ByReceiver) => return,
            Err(error) => error.to_string(),
        };
        if sender.send(Notice::Disconnected(reason)).await.is_err() {
            return;
        }
        tokio::time::sleep(backoff).await;
        backoff = next_backoff(backoff);
    }
}

/// The wait after `backoff`: twice as long, up to [`MAX_BACKOFF`].
fn next_backoff(backoff: Duration) -> Duration {
    (backoff * 2).min(MAX_BACKOFF)
}

#[derive(Debug, PartialEq, Eq)]
enum Closed {
    ByServer,
    ByReceiver,
}

async fn connect_and_read(
    session: &Session,
    sender: &mpsc::Sender<Notice>,
    backoff: &mut Duration,
) -> Result<Closed, ApiError> {
    let token = session.token().await?;
    let origin = session.api().origin();
    let url = if let Some(rest) = origin.strip_prefix("https://") {
        format!("wss://{rest}/v1/events")
    } else {
        format!("ws://{}/v1/events", origin.trim_start_matches("http://"))
    };
    let mut request = url
        .as_str()
        .into_client_request()
        .map_err(|error| ApiError::Network(error.to_string()))?;
    request.headers_mut().insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|error| ApiError::Decode(error.to_string()))?,
    );
    let connector = if origin.starts_with("https://") {
        Connector::Rustls(Arc::new(client_config(session.api().trust())?))
    } else {
        Connector::Plain
    };
    let (mut socket, _) =
        tokio_tungstenite::connect_async_tls_with_config(request, None, false, Some(connector))
            .await
            .map_err(|error| ApiError::Network(format!("event socket: {error}")))?;
    *backoff = FIRST_BACKOFF;
    if sender.send(Notice::Connected).await.is_err() {
        return Ok(Closed::ByReceiver);
    }
    if let Some(closed) = read(&mut socket, sender).await? {
        return Ok(closed);
    }
    // A token that expired meanwhile is renewed on the next connection.
    session.forget_token().await;
    Ok(Closed::ByServer)
}

/// Forwards the socket's events until one side closes (`Some`) or the stream just ends
/// (`None`).
async fn read<S, E>(
    socket: &mut S,
    sender: &mpsc::Sender<Notice>,
) -> Result<Option<Closed>, ApiError>
where
    S: futures_util::Stream<Item = Result<Message, E>> + Unpin,
    E: std::fmt::Display,
{
    while let Some(message) = socket.next().await {
        let message = message.map_err(|error| ApiError::Network(error.to_string()))?;
        match message {
            Message::Binary(bytes) => {
                let event: Event = decode(&bytes)?;
                if sender.send(Notice::Event(event)).await.is_err() {
                    return Ok(Some(Closed::ByReceiver));
                }
            }
            Message::Close(_) => return Ok(Some(Closed::ByServer)),
            _ => {}
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_backoff_doubles_up_to_a_minute() {
        assert_eq!(next_backoff(FIRST_BACKOFF), Duration::from_secs(2));
        assert_eq!(
            next_backoff(Duration::from_secs(16)),
            Duration::from_secs(32)
        );
        assert_eq!(next_backoff(Duration::from_secs(32)), MAX_BACKOFF);
        assert_eq!(next_backoff(MAX_BACKOFF), MAX_BACKOFF);
    }

    /// What [`read`] makes of `messages`, and the notices it sent.
    fn read_all(
        messages: Vec<Result<Message, String>>,
        receiving: bool,
    ) -> (Result<Option<Closed>, ApiError>, Vec<Notice>) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (sender, mut notices) = mpsc::channel(8);
            if !receiving {
                notices.close();
            }
            let result = read(&mut futures_util::stream::iter(messages), &sender).await;
            drop(sender);
            let mut sent = Vec::new();
            while let Some(notice) = notices.recv().await {
                sent.push(notice);
            }
            (result, sent)
        })
    }

    fn binary(event: &Event) -> Message {
        Message::Binary(minicbor::to_vec(event).unwrap().into())
    }

    #[test]
    fn events_are_forwarded_until_a_side_closes() {
        let event = Event::Devices {
            version: 7,
            by_recovery: false,
        };
        // Pings and text are skipped; a Close ends reading, whatever follows it.
        let (result, sent) = read_all(
            vec![
                Ok(Message::Ping(Vec::new().into())),
                Ok(binary(&event)),
                Ok(Message::Close(None)),
                Ok(Message::Binary(vec![0xff].into())),
            ],
            true,
        );
        assert_eq!(result, Ok(Some(Closed::ByServer)));
        assert_eq!(sent, [Notice::Event(event)]);
        // The stream just ending is told apart from a Close.
        let (result, sent) = read_all(vec![Ok(binary(&event))], true);
        assert_eq!(result, Ok(None));
        assert_eq!(sent.len(), 1);
        // Nobody listening any more.
        let (result, _) = read_all(vec![Ok(binary(&event)), Ok(binary(&event))], false);
        assert_eq!(result, Ok(Some(Closed::ByReceiver)));
        // A broken connection or frame is an error.
        let (result, _) = read_all(vec![Err("reset".into())], true);
        assert_eq!(result, Err(ApiError::Network("reset".into())));
        let (result, _) = read_all(vec![Ok(Message::Binary(vec![0xff].into()))], true);
        assert!(matches!(result, Err(ApiError::Decode(_))));
    }
}
