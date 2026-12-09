//! DLMS/COSEM security suite 0 cryptographic operations.

use aes_gcm::{
    AesGcm, Nonce, Tag,
    aead::{AeadInOut, KeyInit},
    aes::{Aes128, cipher::consts::U12},
};
use std::{error::Error, fmt};

type Aes128Gcm12 = AesGcm<Aes128, U12, U12>;
type Parameters = ([u8; 12], [u8; 16], [u8; 16]);

#[derive(Debug, PartialEq, Eq)]
pub enum CryptoError {
    InvalidHex(&'static str),
    InvalidLength {
        field: &'static str,
        expected: &'static str,
    },
    AuthenticationFailed,
    RandomnessFailed,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHex(field) => write!(f, "{field} must contain hexadecimal bytes"),
            Self::InvalidLength { field, expected } => {
                write!(f, "{field} must contain {expected}")
            }
            Self::AuthenticationFailed => write!(f, "invalid authentication tag"),
            Self::RandomnessFailed => write!(f, "failed to generate random key"),
        }
    }
}

impl Error for CryptoError {}

fn decode(value: &str, field: &'static str) -> Result<Vec<u8>, CryptoError> {
    hex::decode(value).map_err(|_| CryptoError::InvalidHex(field))
}

fn decode_exact<const N: usize>(
    value: &str,
    field: &'static str,
    expected: &'static str,
) -> Result<[u8; N], CryptoError> {
    decode(value, field)?
        .try_into()
        .map_err(|_| CryptoError::InvalidLength { field, expected })
}

fn parameters(
    system_title: &str,
    frame_counter: &str,
    encryption_key: &str,
    authentication_key: &str,
) -> Result<Parameters, CryptoError> {
    let title = decode_exact::<8>(system_title, "system_title", "exactly 8 bytes")?;
    let counter = decode_exact::<4>(frame_counter, "frame_counter", "exactly 4 bytes")?;
    let key = decode_exact::<16>(encryption_key, "encryption_key", "exactly 16 bytes")?;
    let auth_key =
        decode_exact::<16>(authentication_key, "authentication_key", "exactly 16 bytes")?;

    let mut nonce = [0_u8; 12];
    nonce[..8].copy_from_slice(&title);
    nonce[8..].copy_from_slice(&counter);
    Ok((nonce, key, auth_key))
}

fn aad(security_header: u8, auth_key: &[u8; 16], extra: &[u8]) -> Vec<u8> {
    let mut result = Vec::with_capacity(1 + auth_key.len() + extra.len());
    result.push(security_header);
    result.extend_from_slice(auth_key);
    result.extend_from_slice(extra);
    result
}

/// Generates a random 128-bit key as lowercase hexadecimal text.
pub fn generate_key() -> Result<String, CryptoError> {
    let mut key = [0_u8; 16];
    getrandom::fill(&mut key).map_err(|_| CryptoError::RandomnessFailed)?;
    Ok(hex::encode(key))
}

/// Encrypts an APDU and appends its 12-byte GCM authentication tag.
pub fn encrypt_apdu(
    system_title: &str,
    frame_counter: &str,
    encryption_key: &str,
    authentication_key: &str,
    plaintext: &str,
) -> Result<String, CryptoError> {
    let (nonce, key, auth_key) = parameters(
        system_title,
        frame_counter,
        encryption_key,
        authentication_key,
    )?;
    let mut message = decode(plaintext, "plaintext")?;
    let cipher = Aes128Gcm12::new_from_slice(&key).expect("AES-128 key is 16 bytes");
    let tag = cipher
        .encrypt_inout_detached(
            &Nonce::<U12>::from(nonce),
            &aad(0x30, &auth_key, &[]),
            message.as_mut_slice().into(),
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    message.extend_from_slice(&tag);
    Ok(hex::encode(message))
}

/// Verifies the 12-byte GCM tag, then decrypts an APDU.
pub fn decrypt_apdu(
    system_title: &str,
    frame_counter: &str,
    encryption_key: &str,
    authentication_key: &str,
    ciphertext_with_tag: &str,
) -> Result<String, CryptoError> {
    let (nonce, key, auth_key) = parameters(
        system_title,
        frame_counter,
        encryption_key,
        authentication_key,
    )?;
    let mut message = decode(ciphertext_with_tag, "ciphertext_with_tag")?;
    if message.len() < 12 {
        return Err(CryptoError::InvalidLength {
            field: "ciphertext_with_tag",
            expected: "at least a 12-byte tag",
        });
    }
    let tag_bytes = message.split_off(message.len() - 12);
    let tag = Tag::<U12>::try_from(tag_bytes.as_slice()).expect("tag is 12 bytes");
    let cipher = Aes128Gcm12::new_from_slice(&key).expect("AES-128 key is 16 bytes");
    cipher
        .decrypt_inout_detached(
            &Nonce::<U12>::from(nonce),
            &aad(0x30, &auth_key, &[]),
            message.as_mut_slice().into(),
            &tag,
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    Ok(hex::encode(message))
}

/// Computes the 12-byte HLS-GMAC tag for an 8 to 64-byte challenge.
pub fn auth_apdu(
    system_title: &str,
    frame_counter: &str,
    encryption_key: &str,
    authentication_key: &str,
    challenge: &str,
) -> Result<String, CryptoError> {
    let (nonce, key, auth_key) = parameters(
        system_title,
        frame_counter,
        encryption_key,
        authentication_key,
    )?;
    let challenge = decode(challenge, "challenge")?;
    if !(8..=64).contains(&challenge.len()) {
        return Err(CryptoError::InvalidLength {
            field: "challenge",
            expected: "between 8 and 64 bytes",
        });
    }
    let cipher = Aes128Gcm12::new_from_slice(&key).expect("AES-128 key is 16 bytes");
    let mut empty = [];
    let tag = cipher
        .encrypt_inout_detached(
            &Nonce::<U12>::from(nonce),
            &aad(0x10, &auth_key, &challenge),
            empty.as_mut_slice().into(),
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    Ok(hex::encode(tag))
}

/// Verifies a 12-byte HLS-GMAC tag for an 8 to 64-byte challenge.
pub fn verify_auth_apdu(
    system_title: &str,
    frame_counter: &str,
    encryption_key: &str,
    authentication_key: &str,
    challenge: &str,
    tag: &str,
) -> Result<bool, CryptoError> {
    let (nonce, key, auth_key) = parameters(
        system_title,
        frame_counter,
        encryption_key,
        authentication_key,
    )?;
    let challenge = decode(challenge, "challenge")?;
    if !(8..=64).contains(&challenge.len()) {
        return Err(CryptoError::InvalidLength {
            field: "challenge",
            expected: "between 8 and 64 bytes",
        });
    }
    let tag = decode_exact::<12>(tag, "tag", "exactly 12 bytes")?;
    let cipher = Aes128Gcm12::new_from_slice(&key).expect("AES-128 key is 16 bytes");
    let mut empty = [];
    Ok(cipher
        .decrypt_inout_detached(
            &Nonce::<U12>::from(nonce),
            &aad(0x10, &auth_key, &challenge),
            empty.as_mut_slice().into(),
            &Tag::<U12>::from(tag),
        )
        .is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    const EK: &str = "000102030405060708090A0B0C0D0E0F";
    const AK: &str = "D0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF";
    const TITLE: &str = "4D4D4D0000BC614E";
    const COUNTER: &str = "01234567";
    const APDU: &str = "C0010000080000010000FF0200";
    const ENCRYPTED: &str = "411312ff935a47566827c467bc7d825c3be4a77c3fcc056b6b";

    #[test]
    fn green_book_table_40() {
        assert_eq!(
            encrypt_apdu(TITLE, COUNTER, EK, AK, APDU).unwrap(),
            ENCRYPTED
        );
        assert_eq!(
            decrypt_apdu(TITLE, COUNTER, EK, AK, ENCRYPTED).unwrap(),
            APDU.to_lowercase()
        );
    }

    #[test]
    fn green_book_table_43_client() {
        assert_eq!(
            auth_apdu("4D4D4D0000000001", "00000001", EK, AK, "503677524A323146").unwrap(),
            "1a52fe7dd3e72748973c1e28"
        );
    }

    #[test]
    fn green_book_table_43_server() {
        assert_eq!(
            auth_apdu(TITLE, COUNTER, EK, AK, "4B35366956616759").unwrap(),
            "fe1466afb3dbcd4f9389e2b7"
        );
    }

    #[test]
    fn green_book_table_43_verification() {
        assert_eq!(
            verify_auth_apdu(
                "4D4D4D0000000001",
                "00000001",
                EK,
                AK,
                "503677524A323146",
                "1A52FE7DD3E72748973C1E28"
            ),
            Ok(true)
        );
        assert_eq!(
            verify_auth_apdu(
                TITLE,
                COUNTER,
                EK,
                AK,
                "4B35366956616759",
                "FE1466AFB3DBCD4F9389E2B7"
            ),
            Ok(true)
        );
        assert_eq!(
            verify_auth_apdu(
                "4D4D4D0000000001",
                "00000001",
                EK,
                AK,
                "503677524A323146",
                "1A52FE7DD3E72748973C1E20"
            ),
            Ok(false)
        );
        assert_eq!(
            verify_auth_apdu(
                "4D4D4D0000000001",
                "00000001",
                EK,
                AK,
                "503677524A323147",
                "1A52FE7DD3E72748973C1E28"
            ),
            Ok(false)
        );
        assert!(matches!(
            verify_auth_apdu(
                "4D4D4D0000000001",
                "00000001",
                EK,
                AK,
                "503677524A323146",
                "ABCD"
            ),
            Err(CryptoError::InvalidLength { field: "tag", .. })
        ));
    }

    #[test]
    fn modified_tag_is_rejected() {
        let mut tampered = ENCRYPTED.to_string();
        tampered.replace_range(tampered.len() - 1.., "0");
        assert_eq!(
            decrypt_apdu(TITLE, COUNTER, EK, AK, &tampered),
            Err(CryptoError::AuthenticationFailed)
        );
    }
}
