//! LOB cells: the head a row carries, and GET_LOB_DATA (32), read until the server says the
//! LOB is over (DM's JDBC driver `dm.jdbc.a.a.r`). Command 31 is LOB TRUNCATE, never a read.

use crate::cmd;
use crate::error::{Error, Result};
use crate::frame::{Reply, Request};
use crate::reader::Reader;

/// CLOB reads count characters, BLOB reads bytes.
pub const CLOB_CHUNK_CHARS: i32 = 16000;
pub const BLOB_CHUNK_BYTES: i32 = 32000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LobHead {
    /// 1 in the row; 2 or 4 out of it.
    pub storage: u8,
    pub id: i64,
    pub byte_length: u32,
    pub group: u16,
    pub file: u16,
    pub page: i32,
    pub table_id: Option<i32>,
    pub column_id: Option<u16>,
    pub rowid: Vec<u8>,
    head_len: usize,
}

impl LobHead {
    pub fn in_row(&self) -> bool {
        self.storage == 1
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LobLayout {
    pub message_version: u16,
    pub new_lob: bool,
    pub long_lob: bool,
}

pub fn parse_head(raw: &[u8], layout: LobLayout) -> Result<LobHead> {
    let mut reader = Reader::new(raw);
    let storage = reader.u8()?;
    let id = reader.i64()?;
    let byte_length = reader.u32()?;
    let rowid_len = if layout.message_version >= 9 { 12 } else { 8 };
    let head_len = if layout.new_lob {
        27 + rowid_len + 8
    } else if storage == 1 {
        13
    } else {
        21
    };
    if raw.len() < head_len {
        return Err(Error::Truncated {
            needed: head_len,
            available: raw.len(),
        });
    }
    let (mut group, mut file, mut page) = (0, 0, 0);
    if head_len >= 21 {
        group = reader.u16()?;
        file = reader.u16()?;
        page = reader.i32()?;
    }
    let (mut table_id, mut column_id, mut rowid) = (None, None, Vec::new());
    if layout.new_lob {
        table_id = Some(reader.i32()?);
        column_id = Some(reader.u16()?);
        rowid = reader.bytes(rowid_len)?.to_vec();
    }
    Ok(LobHead {
        storage,
        id,
        byte_length,
        group,
        file,
        page,
        table_id,
        column_id,
        rowid,
        head_len,
    })
}

/// The bytes after the head of an in-row LOB.
pub fn in_row_data<'a>(raw: &'a [u8], head: &LobHead) -> &'a [u8] {
    &raw[head.head_len.min(raw.len())..]
}

/// Where the previous read left off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LobCursor {
    pub file: i16,
    pub page: i32,
    pub total: i64,
    pub offset: i64,
}

impl LobCursor {
    pub fn start(head: &LobHead) -> Self {
        LobCursor {
            file: head.file as i16,
            page: head.page,
            total: 0,
            offset: 0,
        }
    }
}

pub struct LobReadRequest<'a> {
    pub handle: i32,
    pub head: &'a LobHead,
    pub clob: bool,
    /// From the column descriptor, for a head that does not carry them.
    pub table_id: i32,
    pub column_id: i16,
    pub cursor: LobCursor,
    pub length: i32,
    pub layout: LobLayout,
}

pub fn read_request(read: &LobReadRequest<'_>) -> Request {
    let head = read.head;
    let mut body = Vec::with_capacity(80);
    body.push(u8::from(read.clob));
    body.extend(head.table_id.unwrap_or(read.table_id).to_le_bytes());
    body.extend(
        head.column_id
            .unwrap_or(read.column_id as u16)
            .to_le_bytes(),
    );
    body.extend(head.id.to_le_bytes());
    body.extend(head.group.to_le_bytes());
    body.extend(head.file.to_le_bytes());
    body.extend(head.page.to_le_bytes());
    body.extend(read.cursor.file.to_le_bytes());
    body.extend(read.cursor.page.to_le_bytes());
    if read.layout.long_lob {
        body.extend(read.cursor.total.to_le_bytes());
        body.extend(read.cursor.offset.to_le_bytes());
    } else {
        body.extend((read.cursor.total as u32).to_le_bytes());
        body.extend((read.cursor.offset as i32).to_le_bytes());
    }
    body.extend(read.length.to_le_bytes());
    if read.layout.new_lob {
        body.extend(&head.rowid);
        if !read.layout.long_lob {
            body.extend(u16::MAX.to_le_bytes());
            body.extend(u16::MAX.to_le_bytes());
            body.extend((-1i32).to_le_bytes());
        }
    }
    Request::new(cmd::GET_LOB_DATA, read.handle)
        .u8(21, 1)
        .body(body)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LobChunk {
    pub over: bool,
    pub data: Vec<u8>,
    /// Characters in a CLOB chunk; the next offset moves by this, not by bytes.
    pub char_count: Option<u32>,
    pub cursor_file: i16,
    pub cursor_page: i32,
    pub total: i64,
}

pub fn parse_read(reply: &Reply, layout: LobLayout) -> Result<LobChunk> {
    let mut reader = Reader::new(&reply.body);
    let over = reader.u8()? == 1;
    let length = reader.u32()? as usize;
    // Past the end the server can send only the flag and a zero length, with no cursor.
    if length == 0 && reader.remaining() == 0 {
        return Ok(LobChunk {
            over: true,
            data: Vec::new(),
            char_count: None,
            cursor_file: 0,
            cursor_page: 0,
            total: 0,
        });
    }
    let cursor_file = reader.i16()?;
    let cursor_page = reader.i32()?;
    let total = if layout.long_lob {
        reader.i64()?
    } else {
        i64::from(reader.i32()?)
    };
    let data = reader.bytes(length)?.to_vec();
    let char_count = if reader.remaining() >= 4 {
        Some(reader.u32()?)
    } else {
        None
    };
    Ok(LobChunk {
        over,
        data,
        char_count,
        cursor_file,
        cursor_page,
        total,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::Header;

    const LAYOUT: LobLayout = LobLayout {
        message_version: 10,
        new_lob: true,
        long_lob: false,
    };

    fn head_bytes(storage: u8, length: u32) -> Vec<u8> {
        let mut raw = vec![storage];
        raw.extend(747i64.to_le_bytes());
        raw.extend(length.to_le_bytes());
        raw.extend(4u16.to_le_bytes());
        raw.extend(0u16.to_le_bytes());
        raw.extend(246i32.to_le_bytes());
        raw.extend(1234i32.to_le_bytes());
        raw.extend(1u16.to_le_bytes());
        raw.extend([9u8; 12]);
        raw.extend((length as i64).to_le_bytes());
        raw
    }

    #[test]
    fn heads_are_47_bytes_with_new_lobs() {
        let mut raw = head_bytes(1, 3);
        assert_eq!(raw.len(), 47);
        raw.extend(b"abc");
        let head = parse_head(&raw, LAYOUT).unwrap();
        assert!(head.in_row());
        assert_eq!(in_row_data(&raw, &head), b"abc");
        let empty = head_bytes(1, 0);
        assert!(in_row_data(&empty, &parse_head(&empty, LAYOUT).unwrap()).is_empty());
    }

    #[test]
    fn out_of_row_read_request_matches_jdbc() {
        let raw = head_bytes(2, 20000);
        let head = parse_head(&raw, LAYOUT).unwrap();
        assert!(!head.in_row());
        let request = read_request(&LobReadRequest {
            handle: 6,
            head: &head,
            clob: true,
            table_id: 0,
            column_id: 0,
            cursor: LobCursor {
                total: 8192,
                offset: 8192,
                ..LobCursor::start(&head)
            },
            length: CLOB_CHUNK_CHARS,
            layout: LAYOUT,
        });
        assert_eq!(request.command(), 32);
        assert_eq!(request.header_bytes()[21], 1);
        let mut body = vec![1u8];
        body.extend(1234i32.to_le_bytes());
        body.extend(1u16.to_le_bytes());
        body.extend(747i64.to_le_bytes());
        body.extend(4u16.to_le_bytes());
        body.extend(0u16.to_le_bytes());
        body.extend(246i32.to_le_bytes());
        body.extend(0i16.to_le_bytes());
        body.extend(246i32.to_le_bytes());
        body.extend(8192u32.to_le_bytes());
        body.extend(8192i32.to_le_bytes());
        body.extend(16000i32.to_le_bytes());
        body.extend([9u8; 12]);
        body.extend([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
        assert_eq!(request.body_bytes(), &body[..]);
    }

    #[test]
    fn read_reply_gives_data_and_char_count() {
        let mut body = vec![1u8];
        body.extend(6u32.to_le_bytes());
        body.extend(0i16.to_le_bytes());
        body.extend(250i32.to_le_bytes());
        body.extend(6i32.to_le_bytes());
        body.extend("中文".as_bytes());
        body.extend(2u32.to_le_bytes());
        let chunk = parse_read(
            &Reply {
                header: Header([0; 64]),
                body,
            },
            LAYOUT,
        )
        .unwrap();
        assert!(chunk.over);
        assert_eq!(chunk.data, "中文".as_bytes());
        assert_eq!(chunk.char_count, Some(2));
        assert_eq!(chunk.cursor_page, 250);
    }

    #[test]
    fn test_lob_read_response_eof() {
        let chunk = parse_read(
            &Reply {
                header: Header([0; 64]),
                body: vec![1, 0, 0, 0, 0],
            },
            LAYOUT,
        )
        .unwrap();
        assert!(chunk.over);
        assert!(chunk.data.is_empty());
        let cut = Reply {
            header: Header([0; 64]),
            body: vec![0, 3, 0, 0, 0],
        };
        assert!(parse_read(&cut, LAYOUT).is_err());
    }

    #[test]
    fn a_short_head_is_refused() {
        assert!(parse_head(&[2, 0, 0], LAYOUT).is_err());
    }
}
