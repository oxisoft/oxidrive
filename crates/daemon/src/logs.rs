//! The daemon's log (docs/client.md, "Logs"): every line goes to stderr, which journald and
//! launchd collect, and the last [`RING_LINES`] stay in memory for `oxidrive logs`.

use std::collections::VecDeque;
use std::io::{self, Write};
use std::sync::{Arc, Mutex, PoisonError};

/// How many lines the ring keeps.
pub const RING_LINES: usize = 1000;

/// The last lines, shared between the log writer and the request handler.
#[derive(Debug, Clone)]
pub struct Ring {
    inner: Arc<Mutex<VecDeque<String>>>,
    capacity: usize,
}

impl Default for Ring {
    fn default() -> Self {
        Self::with_capacity(RING_LINES)
    }
}

impl Ring {
    /// A ring that keeps the last `capacity` lines.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(VecDeque::with_capacity(capacity))),
            capacity,
        }
    }

    /// Adds one line, dropping the oldest when full.
    pub fn push(&self, line: String) {
        if self.capacity == 0 {
            return;
        }
        let mut lines = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if lines.len() == self.capacity {
            lines.pop_front();
        }
        lines.push_back(line);
    }

    /// The last `count` lines, oldest first.
    #[must_use]
    pub fn last(&self, count: usize) -> Vec<String> {
        let lines = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let skip = lines.len().saturating_sub(count);
        lines.iter().skip(skip).cloned().collect()
    }
}

/// A `tracing_subscriber` writer: each event goes to stderr and, line by line, to the ring.
#[derive(Debug, Clone)]
pub struct Tee {
    ring: Ring,
}

impl Tee {
    /// Writes into `ring` (and stderr).
    #[must_use]
    pub const fn new(ring: Ring) -> Self {
        Self { ring }
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Tee {
    type Writer = TeeWriter;

    fn make_writer(&'a self) -> Self::Writer {
        TeeWriter {
            ring: self.ring.clone(),
            buffer: Vec::new(),
        }
    }
}

/// One event's writer: buffers the event, hands it over on drop.
#[derive(Debug)]
pub struct TeeWriter {
    ring: Ring,
    buffer: Vec<u8>,
}

impl Write for TeeWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.buffer.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for TeeWriter {
    fn drop(&mut self) {
        if self.buffer.is_empty() {
            return;
        }
        let _ = io::stderr().write_all(&self.buffer);
        for line in String::from_utf8_lossy(&self.buffer).lines() {
            if !line.is_empty() {
                self.ring.push(line.to_owned());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use tracing_subscriber::fmt::MakeWriter as _;

    use super::*;

    #[test]
    fn the_ring_keeps_the_newest_lines() {
        let ring = Ring::with_capacity(3);
        for n in 0..5 {
            ring.push(format!("line {n}"));
        }
        assert_eq!(ring.last(10), ["line 2", "line 3", "line 4"]);
        assert_eq!(ring.last(2), ["line 3", "line 4"]);
        assert_eq!(ring.last(0), Vec::<String>::new());
        let empty = Ring::with_capacity(0);
        empty.push("x".to_owned());
        assert_eq!(empty.last(1), Vec::<String>::new());
    }

    #[test]
    fn the_tee_splits_an_event_into_lines() {
        let ring = Ring::with_capacity(10);
        let tee = Tee::new(ring.clone());
        {
            let mut writer = tee.make_writer();
            writer.write_all(b"first\nsec").unwrap();
            writer.write_all(b"ond\n\n").unwrap();
            writer.flush().unwrap();
        }
        drop(tee.make_writer());
        assert_eq!(ring.last(10), ["first", "second"]);
    }
}
