//! Login encryption: a 512-bit Diffie-Hellman exchange in STARTUP, then the user name and
//! password each DES-CFB64 encrypted with the first 8 bytes of the shared secret (DM's JDBC
//! driver `dm.jdbc.a.b.d`, cipher 132: DES, CFB, no padding).

use cfb_mode::cipher::KeyIvInit;
use num_bigint::BigUint;

const PRIME_HEX: &[u8] = b"C009D877BAF5FAF416B7F778E6115DCB90D65217DCC2F08A9DFCB5A192C593EBAB02929266B8DBFC2021039FDBD4B7FDE2B996E00008F57AE6EFB4ED3F17B6D3";
const GENERATOR: u32 = 5;
const IV: [u8; 8] = [0x20, 0x21, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28];
pub const PUBLIC_KEY_LEN: usize = 64;

fn prime() -> BigUint {
    BigUint::parse_bytes(PRIME_HEX, 16).unwrap_or_default()
}

/// The client's half of the exchange.
pub struct KeyExchange {
    secret: BigUint,
}

impl KeyExchange {
    /// `random` must come from a CSPRNG; it is reduced into [2, p - 2].
    pub fn new(random: &[u8; 64]) -> Self {
        let p = prime();
        let span = &p - BigUint::from(3u32);
        KeyExchange {
            secret: BigUint::from_bytes_be(random) % span + BigUint::from(2u32),
        }
    }

    /// g^x mod p, big-endian, left-padded to 64 bytes.
    pub fn public_key(&self) -> [u8; PUBLIC_KEY_LEN] {
        let value = BigUint::from(GENERATOR).modpow(&self.secret, &prime());
        let bytes = value.to_bytes_be();
        let mut out = [0u8; PUBLIC_KEY_LEN];
        out[PUBLIC_KEY_LEN - bytes.len()..].copy_from_slice(&bytes);
        out
    }

    /// The DES key: the first 8 bytes of serverPub^x mod p in minimal big-endian form.
    pub fn session_key(&self, server_public_key: &[u8]) -> Option<[u8; 8]> {
        let p = prime();
        let server = BigUint::from_bytes_be(server_public_key);
        if server <= BigUint::from(1u32) || server >= &p - BigUint::from(1u32) {
            return None;
        }
        let shared = server.modpow(&self.secret, &p).to_bytes_be();
        shared.get(..8)?.try_into().ok()
    }
}

/// One login field, encrypted from the IV on its own.
pub fn encrypt_field(key: &[u8; 8], data: &[u8]) -> Vec<u8> {
    let mut out = data.to_vec();
    cfb_mode::Encryptor::<des::Des>::new(key.into(), &IV.into()).encrypt(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    // Measured on DM 8.1: the server accepted these bytes as SYSDBA / Tablepro123.
    #[test]
    fn fields_encrypt_as_the_server_decrypts_them() {
        let key: [u8; 8] = hex("796b161840a8e713").try_into().unwrap();
        assert_eq!(encrypt_field(&key, b"SYSDBA"), hex("5ffa4bbaf6b9"));
        assert_eq!(
            encrypt_field(&key, b"Tablepro123"),
            hex("58c27a92d188c7cd848665")
        );
        assert!(encrypt_field(&key, b"").is_empty());
    }

    #[test]
    fn both_sides_derive_the_same_key() {
        let client = KeyExchange::new(&[7u8; 64]);
        let server = KeyExchange::new(&[201u8; 64]);
        let client_public = client.public_key();
        let server_public = server.public_key();
        assert_eq!(client_public.len(), 64);
        assert_ne!(client_public, server_public);
        assert_eq!(
            client.session_key(&server_public),
            server.session_key(&client_public)
        );
        assert!(client.session_key(&server_public).is_some());
    }

    #[test]
    fn degenerate_server_keys_are_refused() {
        let client = KeyExchange::new(&[7u8; 64]);
        assert_eq!(client.session_key(&[1]), None);
        assert_eq!(client.session_key(&[]), None);
        let mut p_minus_one = prime().to_bytes_be();
        *p_minus_one.last_mut().unwrap() -= 1;
        assert_eq!(client.session_key(&p_minus_one), None);
    }

    #[test]
    fn the_prime_is_512_bits() {
        assert_eq!(prime().bits(), 512);
    }
}
