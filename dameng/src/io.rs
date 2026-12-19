//! Frames over a transport. Reads wait in short ticks so the caller can act on a cancel or a
//! deadline between them; a partial frame stays buffered across ticks.

use crate::error::Error;
use crate::transport::Transport;
use dameng_protocol::{cmd, Reply, Request};
use std::io::{ErrorKind, Read, Write};
use std::time::{Duration, Instant};

const READ_CHUNK: usize = 256 * 1024;

pub(crate) struct Io {
    transport: Box<dyn Transport>,
    buffer: Vec<u8>,
    tick: Option<Duration>,
    lost: bool,
}

impl Io {
    pub(crate) fn new(transport: Box<dyn Transport>) -> Self {
        Io {
            transport,
            buffer: Vec::new(),
            tick: None,
            lost: false,
        }
    }

    pub(crate) fn is_lost(&self) -> bool {
        self.lost
    }

    /// Closes the socket without reading; the connection is gone from here on.
    pub(crate) fn kill(&mut self) {
        if !self.lost {
            self.lost = true;
            self.transport.shutdown();
        }
    }

    fn fail(&mut self, message: String) -> Error {
        self.kill();
        Error::lost(message)
    }

    pub(crate) fn send(&mut self, request: &Request) -> Result<(), Error> {
        if self.lost {
            return Err(Error::lost("The connection is closed."));
        }
        let bytes = request.encode();
        match self
            .transport
            .write_all(&bytes)
            .and_then(|()| self.transport.flush())
        {
            Ok(()) => Ok(()),
            Err(error) => Err(self.fail(format!("Sending to the server failed: {error}"))),
        }
    }

    /// A whole frame, or `None` when `tick` passed without one.
    pub(crate) fn poll(&mut self, tick: Duration) -> Result<Option<Reply>, Error> {
        if self.lost {
            return Err(Error::lost("The connection is closed."));
        }
        let started = Instant::now();
        let mut read_once = false;
        loop {
            match Reply::take(&mut self.buffer) {
                Ok(Some(reply)) if reply.header.command() == cmd::SERVER_NOTICE => continue,
                Ok(Some(reply)) => return Ok(Some(reply)),
                Ok(None) => {}
                Err(error) => return Err(self.fail(error.to_string())),
            }
            // A peer that trickles bytes must not keep the caller from its cancel and deadlines.
            if read_once && started.elapsed() >= tick {
                return Ok(None);
            }
            if self.tick != Some(tick) {
                if let Err(error) = self.transport.set_read_timeout(Some(tick)) {
                    return Err(self.fail(format!("Setting the read timeout failed: {error}")));
                }
                self.tick = Some(tick);
            }
            let start = self.buffer.len();
            self.buffer.resize(start + READ_CHUNK, 0);
            let read = self.transport.read(&mut self.buffer[start..]);
            read_once = true;
            match read {
                Ok(0) => {
                    self.buffer.truncate(start);
                    return Err(self.fail("The server closed the connection.".into()));
                }
                Ok(count) => self.buffer.truncate(start + count),
                Err(error)
                    if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
                {
                    self.buffer.truncate(start);
                    return Ok(None);
                }
                Err(error) if error.kind() == ErrorKind::Interrupted => {
                    self.buffer.truncate(start);
                }
                Err(error) => {
                    self.buffer.truncate(start);
                    return Err(self.fail(format!("Reading from the server failed: {error}")));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::io;
    use std::sync::{Arc, Mutex};

    // Hands out scripted reads; `None` is a read timeout.
    struct Scripted {
        reads: Mutex<VecDeque<Option<Vec<u8>>>>,
        written: Arc<Mutex<Vec<u8>>>,
    }

    impl Read for Scripted {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            match self.reads.lock().unwrap().pop_front() {
                Some(Some(bytes)) => {
                    out[..bytes.len()].copy_from_slice(&bytes);
                    Ok(bytes.len())
                }
                Some(None) => Err(io::Error::from(ErrorKind::WouldBlock)),
                None => Ok(0),
            }
        }
    }

    impl Write for Scripted {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.written.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Transport for Scripted {
        fn set_read_timeout(&self, _: Option<Duration>) -> io::Result<()> {
            Ok(())
        }
        fn shutdown(&self) {}
    }

    fn io(reads: Vec<Option<Vec<u8>>>) -> Io {
        Io::new(Box::new(Scripted {
            reads: Mutex::new(reads.into()),
            written: Arc::new(Mutex::new(Vec::new())),
        }))
    }

    #[test]
    fn a_frame_split_across_timeouts_is_kept() {
        let frame = Request::new(0, 1).body(vec![7; 10]).encode();
        let notice = Request::new(cmd::SERVER_NOTICE, 0).encode();
        let mut io = io(vec![
            Some(frame[..30].to_vec()),
            None,
            Some([&frame[30..], &notice[..]].concat()),
        ]);
        let tick = Duration::from_secs(1);
        assert_eq!(io.poll(tick).unwrap(), None);
        let reply = io.poll(tick).unwrap().unwrap();
        assert_eq!(reply.body, vec![7; 10]);
        assert!(io.poll(tick).is_err());
        assert!(io.is_lost());
    }

    struct Trickle(VecDeque<u8>);

    impl Read for Trickle {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            std::thread::sleep(Duration::from_millis(1));
            match self.0.pop_front() {
                Some(byte) => {
                    out[0] = byte;
                    Ok(1)
                }
                None => Err(io::Error::from(ErrorKind::WouldBlock)),
            }
        }
    }

    impl Write for Trickle {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Transport for Trickle {
        fn set_read_timeout(&self, _: Option<Duration>) -> io::Result<()> {
            Ok(())
        }
        fn shutdown(&self) {}
    }

    #[test]
    fn a_trickling_frame_still_yields_each_tick() {
        let frame = Request::new(0, 1).body(vec![7; 10]).encode();
        let mut io = Io::new(Box::new(Trickle(frame.iter().copied().collect())));
        let tick = Duration::from_millis(5);
        assert_eq!(io.poll(tick).unwrap(), None);
        assert!(!io.buffer.is_empty() && io.buffer.len() < frame.len());
        let mut polls = 1;
        let reply = loop {
            polls += 1;
            if let Some(reply) = io.poll(tick).unwrap() {
                break reply;
            }
        };
        assert_eq!(reply.body, vec![7; 10]);
        assert!(polls > 2);
    }

    #[test]
    fn a_closed_stream_loses_the_connection() {
        let mut io = io(vec![]);
        let error = io.poll(Duration::from_millis(1)).unwrap_err();
        assert!(error.connection_lost);
        assert!(io.send(&Request::new(1, 0)).unwrap_err().connection_lost);
    }
}
