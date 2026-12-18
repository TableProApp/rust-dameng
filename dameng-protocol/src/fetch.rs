//! FETCH (7): the next rows of an open cursor (DM's JDBC driver `dm.jdbc.a.a.h`).

use crate::cmd;
use crate::error::{Error, Result};
use crate::frame::{Reply, Request};
use crate::reader::Reader;
use crate::reply::{parse_rows, Layout, Row, UNFINISHED};

/// `buffer_prefetch_kb` sets the batch size; fetchRows is ignored by the server (measured).
pub fn request(handle: i32, start: i64, buffer_prefetch_kb: i32) -> Request {
    Request::new(cmd::FETCH, handle)
        .i64(20, start)
        .i64(28, i64::MAX)
        .i16(36, 0)
        .i32(38, buffer_prefetch_kb)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchReply {
    /// The cursor's row count once the last row is out.
    pub total: Option<i64>,
    pub rows: Vec<Row>,
}

pub fn parse(reply: &Reply, column_count: usize, layout: Layout) -> Result<FetchReply> {
    let total = reply.header.i64(20);
    let count = reply.header.i32(28);
    let count =
        usize::try_from(count).map_err(|_| Error::Malformed(format!("row count {count}")))?;
    let rows = parse_rows(&mut Reader::new(&reply.body), count, column_count, layout)?;
    Ok(FetchReply {
        total: (total != UNFINISHED).then_some(total),
        rows,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::Header;

    #[test]
    fn request_carries_its_fields_in_the_header() {
        let request = request(3, 100, 512);
        let header = request.header_bytes();
        assert_eq!(request.command(), 7);
        assert_eq!(&header[20..28], &100i64.to_le_bytes());
        assert_eq!(&header[28..36], &i64::MAX.to_le_bytes());
        assert_eq!(&header[36..38], &[0, 0]);
        assert_eq!(&header[38..42], &512i32.to_le_bytes());
        assert!(request.body_bytes().is_empty());
    }

    #[test]
    fn reply_gives_rows_and_the_final_total() {
        let mut header = [0u8; 64];
        header[20..28].copy_from_slice(&200000i64.to_le_bytes());
        header[28..32].copy_from_slice(&1i32.to_le_bytes());
        let mut body = vec![0u8; 2 + 12 + 2];
        body.extend(4u16.to_le_bytes());
        body.extend(7i32.to_le_bytes());
        let layout = Layout {
            message_version: 10,
            base_column_names: true,
        };
        let parsed = parse(
            &Reply {
                header: Header(header),
                body,
            },
            1,
            layout,
        )
        .unwrap();
        assert_eq!(parsed.total, Some(200000));
        assert_eq!(parsed.rows, vec![vec![Some(7i32.to_le_bytes().to_vec())]]);
    }
}
