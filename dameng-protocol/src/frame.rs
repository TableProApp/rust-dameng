//! The 64-byte frame header: handle i32 @0, command u16 @4, body length i32 @6, return code i32
//! @10, then an XOR checksum of bytes 0..19 at @19. Bytes 20..63 carry each command's fields.

use crate::error::{Error, Result};

pub const HEADER_LEN: usize = 64;
const CHECKSUM_AT: usize = 19;
// A reply is buffered whole before it is parsed, so a larger body is refused from its header.
const MAX_BODY_LEN: usize = 64 * 1024 * 1024;

fn checksum(header: &[u8]) -> u8 {
    header[..CHECKSUM_AT].iter().fold(0, |sum, b| sum ^ b)
}

/// A request: header fields set by offset, then the body.
#[derive(Debug, Clone)]
pub struct Request {
    header: [u8; HEADER_LEN],
    body: Vec<u8>,
}

impl Request {
    pub fn new(command: u16, handle: i32) -> Self {
        let mut header = [0u8; HEADER_LEN];
        header[0..4].copy_from_slice(&handle.to_le_bytes());
        header[4..6].copy_from_slice(&command.to_le_bytes());
        Request {
            header,
            body: Vec::new(),
        }
    }

    pub fn u8(mut self, at: usize, value: u8) -> Self {
        self.header[at] = value;
        self
    }

    pub fn u16(mut self, at: usize, value: u16) -> Self {
        self.header[at..at + 2].copy_from_slice(&value.to_le_bytes());
        self
    }

    pub fn i16(mut self, at: usize, value: i16) -> Self {
        self.header[at..at + 2].copy_from_slice(&value.to_le_bytes());
        self
    }

    pub fn i32(mut self, at: usize, value: i32) -> Self {
        self.header[at..at + 4].copy_from_slice(&value.to_le_bytes());
        self
    }

    pub fn i64(mut self, at: usize, value: i64) -> Self {
        self.header[at..at + 8].copy_from_slice(&value.to_le_bytes());
        self
    }

    pub fn body(mut self, body: Vec<u8>) -> Self {
        self.body = body;
        self
    }

    pub fn command(&self) -> u16 {
        u16::from_le_bytes([self.header[4], self.header[5]])
    }

    pub fn header_bytes(&self) -> &[u8; HEADER_LEN] {
        &self.header
    }

    pub fn body_bytes(&self) -> &[u8] {
        &self.body
    }

    /// The frame as sent: body length and checksum filled in.
    pub fn encode(&self) -> Vec<u8> {
        let mut header = self.header;
        let length = i32::try_from(self.body.len()).unwrap_or(i32::MAX);
        header[6..10].copy_from_slice(&length.to_le_bytes());
        header[CHECKSUM_AT] = checksum(&header);
        let mut out = Vec::with_capacity(HEADER_LEN + self.body.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&self.body);
        out
    }
}

/// A received header. Getters read fields at fixed offsets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header(pub [u8; HEADER_LEN]);

impl Header {
    pub fn handle(&self) -> i32 {
        self.i32(0)
    }

    pub fn command(&self) -> u16 {
        self.u16(4)
    }

    pub fn body_len(&self) -> Result<usize> {
        let length = self.i32(6);
        let length = usize::try_from(length)
            .map_err(|_| Error::Malformed(format!("negative body length {length}")))?;
        if length > MAX_BODY_LEN {
            return Err(Error::Malformed(format!(
                "body length {length} exceeds {MAX_BODY_LEN} bytes"
            )));
        }
        Ok(length)
    }

    /// Negative for an error, positive for a warning, zero for success.
    pub fn code(&self) -> i32 {
        self.i32(10)
    }

    pub fn u8(&self, at: usize) -> u8 {
        self.0[at]
    }

    pub fn u16(&self, at: usize) -> u16 {
        u16::from_le_bytes([self.0[at], self.0[at + 1]])
    }

    pub fn i16(&self, at: usize) -> i16 {
        i16::from_le_bytes([self.0[at], self.0[at + 1]])
    }

    pub fn i32(&self, at: usize) -> i32 {
        i32::from_le_bytes(self.0[at..at + 4].try_into().unwrap_or([0; 4]))
    }

    pub fn u32(&self, at: usize) -> u32 {
        u32::from_le_bytes(self.0[at..at + 4].try_into().unwrap_or([0; 4]))
    }

    pub fn i64(&self, at: usize) -> i64 {
        i64::from_le_bytes(self.0[at..at + 8].try_into().unwrap_or([0; 8]))
    }
}

/// A received frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub header: Header,
    pub body: Vec<u8>,
}

impl Reply {
    /// Splits one whole frame off the front of `buffer`, or returns `None` while it is incomplete.
    pub fn take(buffer: &mut Vec<u8>) -> Result<Option<Reply>> {
        if buffer.len() < HEADER_LEN {
            return Ok(None);
        }
        let header = Header(buffer[..HEADER_LEN].try_into().unwrap_or([0; HEADER_LEN]));
        if header.0[CHECKSUM_AT] != checksum(&header.0) {
            return Err(Error::Malformed(
                "the header checksum does not match".into(),
            ));
        }
        let total = HEADER_LEN + header.body_len()?;
        if buffer.len() < total {
            return Ok(None);
        }
        let body = buffer[HEADER_LEN..total].to_vec();
        buffer.drain(..total);
        Ok(Some(Reply { header, body }))
    }

    pub fn code(&self) -> i32 {
        self.header.code()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_fills_length_and_checksum() {
        let bytes = Request::new(91, 7)
            .u8(20, 1)
            .i64(40, i64::MAX)
            .body(vec![b'x', 0])
            .encode();
        assert_eq!(bytes.len(), 66);
        assert_eq!(&bytes[0..4], &7i32.to_le_bytes());
        assert_eq!(&bytes[4..6], &91u16.to_le_bytes());
        assert_eq!(&bytes[6..10], &2i32.to_le_bytes());
        assert_eq!(bytes[19], bytes[..19].iter().fold(0, |sum, b| sum ^ b));
        assert_eq!(bytes[20], 1);
        assert_eq!(&bytes[40..48], &i64::MAX.to_le_bytes());
        assert_eq!(&bytes[64..], b"x\0");
    }

    #[test]
    fn take_waits_for_a_whole_frame() {
        let frame = Request::new(0, 3).body(vec![1, 2, 3]).encode();
        let mut buffer = frame[..65].to_vec();
        assert_eq!(Reply::take(&mut buffer).unwrap(), None);
        buffer.extend_from_slice(&frame[65..]);
        buffer.extend_from_slice(&frame[..10]);
        let reply = Reply::take(&mut buffer).unwrap().unwrap();
        assert_eq!(reply.header.handle(), 3);
        assert_eq!(reply.body, vec![1, 2, 3]);
        assert_eq!(buffer.len(), 10);
    }

    fn header_with_length(length: i32) -> Vec<u8> {
        let mut buffer = vec![0u8; 64];
        buffer[6..10].copy_from_slice(&length.to_le_bytes());
        buffer[CHECKSUM_AT] = checksum(&buffer);
        buffer
    }

    #[test]
    fn a_negative_body_length_is_malformed() {
        assert!(Reply::take(&mut header_with_length(-5)).is_err());
    }

    #[test]
    fn an_oversized_body_is_refused_once_the_header_is_in() {
        let mut at_limit = header_with_length(MAX_BODY_LEN as i32);
        assert_eq!(Reply::take(&mut at_limit).unwrap(), None);
        let mut over = header_with_length(MAX_BODY_LEN as i32 + 1);
        assert!(Reply::take(&mut over).is_err());
    }

    #[test]
    fn a_header_failing_its_checksum_is_refused() {
        let mut frame = Request::new(0, 3).body(vec![1, 2, 3]).encode();
        frame[10] ^= 0x80;
        assert!(Reply::take(&mut frame).is_err());
        let mut short = header_with_length(100);
        short[CHECKSUM_AT] ^= 1;
        assert!(Reply::take(&mut short).is_err());
    }
}
