//! Encoding conversion between the server's character set and Rust UTF-8.
//!
//! A DM database keeps text in the character set it was initialised with (`CHARSET`), and it
//! reads statement text in that same set. The STARTUP reply names it at @28: 0 GB18030,
//! 1 UTF-8, 2 EUC-KR, the numbering `SELECT UNICODE()` also uses.

use encoding_rs::{EncoderResult, Encoding, EUC_KR, GB18030, UTF_8};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerEncoding {
    Utf8,
    Gb18030,
    EucKr,
}

impl ServerEncoding {
    /// DM's character set number: 0 GB18030, 1 UTF-8, 2 EUC-KR. `None` for a number DM does
    /// not define.
    pub fn from_code(code: i32) -> Option<Self> {
        match code {
            0 => Some(ServerEncoding::Gb18030),
            1 => Some(ServerEncoding::Utf8),
            2 => Some(ServerEncoding::EucKr),
            _ => None,
        }
    }

    pub fn encoding(&self) -> &'static Encoding {
        match self {
            ServerEncoding::Utf8 => UTF_8,
            ServerEncoding::Gb18030 => GB18030,
            ServerEncoding::EucKr => EUC_KR,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            ServerEncoding::Utf8 => "UTF-8",
            ServerEncoding::Gb18030 => "GB18030",
            ServerEncoding::EucKr => "EUC-KR",
        }
    }
}

/// Convert a UTF-8 string to the server's encoding.
///
/// Returns the first character the server's set cannot hold. UTF-8 and GB18030 cover all of
/// Unicode; EUC-KR does not. Replacing it would store a numeric character reference in the
/// caller's data, so the statement has to be refused instead. A few private-use characters
/// share GB18030 bytes with a standard character (U+E843 encodes as U+9FB9 does), so text
/// holding private-use characters must also decode back to itself.
pub fn encode_to_server(server_encoding: ServerEncoding, s: &str) -> Result<Vec<u8>, char> {
    if server_encoding == ServerEncoding::Utf8 {
        return Ok(s.as_bytes().to_vec());
    }
    let mut encoder = server_encoding.encoding().new_encoder();
    let mut out = Vec::with_capacity(
        encoder
            .max_buffer_length_from_utf8_without_replacement(s.len())
            .unwrap_or(s.len() * 4),
    );
    let mut rest = s;
    loop {
        let (result, read) =
            encoder.encode_from_utf8_to_vec_without_replacement(rest, &mut out, true);
        rest = &rest[read..];
        match result {
            EncoderResult::InputEmpty => return round_trips(server_encoding, s, out),
            EncoderResult::Unmappable(character) => {
                // A lossy character earlier in the text is the first one that cannot be kept.
                let encoded = &s[..s.len() - rest.len() - character.len_utf8()];
                round_trips(server_encoding, encoded, out)?;
                return Err(character);
            }
            EncoderResult::OutputFull => out.reserve(rest.len().max(16) * 4),
        }
    }
}

fn round_trips(
    server_encoding: ServerEncoding,
    s: &str,
    encoded: Vec<u8>,
) -> Result<Vec<u8>, char> {
    let private_use = |c: char| ('\u{E000}'..='\u{F8FF}').contains(&c);
    if !s.chars().any(private_use) {
        return Ok(encoded);
    }
    let decoded = decode_from_server(server_encoding, &encoded);
    match s
        .chars()
        .zip(decoded.chars())
        .find(|(sent, back)| sent != back)
    {
        Some((sent, _)) => Err(sent),
        None if decoded.chars().count() == s.chars().count() => Ok(encoded),
        None => Err(s.chars().find(|c| private_use(*c)).unwrap_or('\u{FFFD}')),
    }
}

/// Convert a UTF-8 string to the server's encoding in pieces of at most `max_bytes`, each cut on a
/// whole character: DM counts a CLOB's characters per piece, so a character split across two
/// pieces is stored as two (measured on UTF-8).
pub fn encode_to_server_chunks(
    server_encoding: ServerEncoding,
    s: &str,
    max_bytes: usize,
) -> Result<Vec<Vec<u8>>, char> {
    // Four bytes is the widest character in all three sets.
    let chars_per_chunk = (max_bytes / 4).max(1);
    let mut chunks = Vec::new();
    let mut rest = s;
    while !rest.is_empty() {
        let cut = rest
            .char_indices()
            .nth(chars_per_chunk)
            .map_or(rest.len(), |(index, _)| index);
        chunks.push(encode_to_server(server_encoding, &rest[..cut])?);
        rest = &rest[cut..];
    }
    Ok(chunks)
}

/// Convert bytes in the server's encoding to UTF-8. Invalid bytes become U+FFFD.
///
/// A value is field content, not a stream: a leading U+FEFF is data, and bytes that look like a
/// byte order mark must not switch the decoder to another encoding.
pub fn decode_from_server(server_encoding: ServerEncoding, data: &[u8]) -> String {
    server_encoding
        .encoding()
        .decode_without_bom_handling(data)
        .0
        .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_names_all_three_sets_and_refuses_others() {
        assert_eq!(ServerEncoding::from_code(0), Some(ServerEncoding::Gb18030));
        assert_eq!(ServerEncoding::from_code(1), Some(ServerEncoding::Utf8));
        assert_eq!(ServerEncoding::from_code(2), Some(ServerEncoding::EucKr));
        assert_eq!(ServerEncoding::from_code(3), None);
    }

    #[test]
    fn chunks_cut_on_whole_characters() {
        let s = "a中😀".repeat(5000);
        for encoding in [ServerEncoding::Utf8, ServerEncoding::Gb18030] {
            let chunks = encode_to_server_chunks(encoding, &s, 32000).unwrap();
            assert!(chunks.iter().all(|chunk| chunk.len() <= 32000));
            let joined: String = chunks
                .iter()
                .map(|chunk| decode_from_server(encoding, chunk))
                .collect();
            assert_eq!(joined, s);
            for chunk in &chunks {
                assert!(!decode_from_server(encoding, chunk).contains('\u{FFFD}'));
            }
        }
        assert!(encode_to_server_chunks(ServerEncoding::Utf8, "", 32000)
            .unwrap()
            .is_empty());
        assert_eq!(
            encode_to_server_chunks(ServerEncoding::EucKr, "안녕 😀", 32000),
            Err('😀')
        );
    }

    #[test]
    fn utf8_roundtrip() {
        let s = "Hello, 世界!";
        let encoded = encode_to_server(ServerEncoding::Utf8, s).unwrap();
        assert_eq!(encoded, s.as_bytes());
        assert_eq!(decode_from_server(ServerEncoding::Utf8, &encoded), s);
    }

    // Bytes as DM 8.1 stores 你好 in a CHARSET=0 database (RAWTOHEX of the column).
    #[test]
    fn gb18030_encodes_as_the_server_stores_it() {
        let encoded = encode_to_server(ServerEncoding::Gb18030, "你好").unwrap();
        assert_eq!(encoded, [0xC4, 0xE3, 0xBA, 0xC3]);
        assert_eq!(
            decode_from_server(ServerEncoding::Gb18030, &encoded),
            "你好"
        );
    }

    #[test]
    fn gb18030_covers_characters_outside_gbk() {
        let s = "達梦 😀 𠀀";
        let encoded = encode_to_server(ServerEncoding::Gb18030, s).unwrap();
        assert_eq!(decode_from_server(ServerEncoding::Gb18030, &encoded), s);
    }

    #[test]
    fn ascii_passes_through() {
        let s = "SELECT * FROM T WHERE A = 'x'";
        for encoding in [ServerEncoding::Gb18030, ServerEncoding::EucKr] {
            assert_eq!(encode_to_server(encoding, s).unwrap(), s.as_bytes());
        }
    }

    #[test]
    fn euc_kr_roundtrip() {
        let encoded = encode_to_server(ServerEncoding::EucKr, "안녕").unwrap();
        assert_eq!(encoded, [0xBE, 0xC8, 0xB3, 0xE7]);
        assert_eq!(decode_from_server(ServerEncoding::EucKr, &encoded), "안녕");
    }

    #[test]
    fn euc_kr_reports_the_first_unmappable_character() {
        assert_eq!(
            encode_to_server(ServerEncoding::EucKr, "안녕 😀 x"),
            Err('😀')
        );
    }

    #[test]
    fn gb18030_refuses_a_private_use_character_it_would_change() {
        assert_eq!(
            encode_to_server(ServerEncoding::Gb18030, "a\u{E843}b"),
            Err('\u{E843}')
        );
        assert_eq!(
            encode_to_server(ServerEncoding::Gb18030, "\u{E843}\u{E5E5}"),
            Err('\u{E843}')
        );
        assert_eq!(
            encode_to_server(ServerEncoding::Gb18030, "a\u{E5E5}"),
            Err('\u{E5E5}')
        );
        assert!(encode_to_server(ServerEncoding::Gb18030, "\u{9FB9}").is_ok());
        let kept = encode_to_server(ServerEncoding::Gb18030, "\u{E000}").unwrap();
        assert_eq!(
            decode_from_server(ServerEncoding::Gb18030, &kept),
            "\u{E000}"
        );
    }

    #[test]
    fn long_input_is_encoded_whole() {
        let s = "中".repeat(10_000);
        let encoded = encode_to_server(ServerEncoding::Gb18030, &s).unwrap();
        assert_eq!(encoded.len(), 20_000);
    }

    #[test]
    fn leading_bom_bytes_are_content() {
        assert_eq!(
            decode_from_server(ServerEncoding::Utf8, "\u{FEFF}x".as_bytes()),
            "\u{FEFF}x"
        );
        // 锘縳 in GB18030 starts with the UTF-8 byte order mark's bytes.
        let gb = encode_to_server(ServerEncoding::Gb18030, "锘縳").unwrap();
        assert_eq!(&gb[..3], [0xEF, 0xBB, 0xBF]);
        assert_eq!(decode_from_server(ServerEncoding::Gb18030, &gb), "锘縳");
    }

    #[test]
    fn empty_string() {
        assert!(encode_to_server(ServerEncoding::Gb18030, "")
            .unwrap()
            .is_empty());
        assert!(decode_from_server(ServerEncoding::Gb18030, &[]).is_empty());
    }

    #[test]
    fn invalid_bytes_decode_to_replacement() {
        let decoded = decode_from_server(ServerEncoding::Gb18030, &[b'a', 0x81]);
        assert!(decoded.contains('\u{FFFD}'));
    }
}
