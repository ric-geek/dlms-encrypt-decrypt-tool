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
    InvalidApdu(&'static str),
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
            Self::InvalidApdu(message) => write!(f, "invalid ciphered APDU: {message}"),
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

fn glo_tag(plain: u8) -> Option<u8> {
    match plain {
        0xc0..=0xc5 => Some(plain + 8),
        0xc7 => Some(0xcf),
        _ => None,
    }
}

fn plain_tag(glo: u8) -> Option<u8> {
    match glo {
        0xc8..=0xcd => Some(glo - 8),
        0xcf => Some(0xc7),
        _ => None,
    }
}

fn encode_axdr_length(length: usize) -> Result<Vec<u8>, CryptoError> {
    if length < 0x80 {
        return Ok(vec![length as u8]);
    }
    let value = u32::try_from(length).map_err(|_| CryptoError::InvalidApdu("body is too long"))?;
    let bytes = value.to_be_bytes();
    let first = bytes
        .iter()
        .position(|byte| *byte != 0)
        .expect("nonzero length");
    let count = bytes.len() - first;
    let mut encoded = Vec::with_capacity(1 + count);
    encoded.push(0x80 | count as u8);
    encoded.extend_from_slice(&bytes[first..]);
    Ok(encoded)
}

fn decode_axdr_length(data: &[u8]) -> Result<(usize, usize), CryptoError> {
    if data.len() < 2 {
        return Err(CryptoError::InvalidApdu("missing length"));
    }
    let first = data[1];
    if first < 0x80 {
        return Ok((usize::from(first), 2));
    }
    let count = usize::from(first & 0x7f);
    if count == 0 || count > 4 || data.len() < 2 + count {
        return Err(CryptoError::InvalidApdu("invalid A-XDR length"));
    }
    let length = data[2..2 + count]
        .iter()
        .fold(0_usize, |value, byte| (value << 8) | usize::from(*byte));
    if length < 0x80 || data[2] == 0 {
        return Err(CryptoError::InvalidApdu("noncanonical A-XDR length"));
    }
    Ok((length, 2 + count))
}

/// Encodes a suite 0 authenticated-encrypted service-specific glo APDU.
pub fn encrypt_glo_apdu(
    system_title: &str,
    frame_counter: &str,
    encryption_key: &str,
    authentication_key: &str,
    plaintext: &str,
) -> Result<String, CryptoError> {
    let apdu = decode(plaintext, "plaintext")?;
    let tag = apdu
        .first()
        .and_then(|byte| glo_tag(*byte))
        .ok_or(CryptoError::InvalidApdu(
            "unsupported plaintext service tag",
        ))?;
    let counter = decode_exact::<4>(frame_counter, "frame_counter", "exactly 4 bytes")?;
    let encrypted = decode(
        &encrypt_apdu(
            system_title,
            frame_counter,
            encryption_key,
            authentication_key,
            plaintext,
        )?,
        "ciphertext_with_tag",
    )?;
    let body_length = 1 + counter.len() + encrypted.len();
    let length = encode_axdr_length(body_length)?;
    let mut result = Vec::with_capacity(1 + length.len() + body_length);
    result.push(tag);
    result.extend_from_slice(&length);
    result.push(0x30);
    result.extend_from_slice(&counter);
    result.extend_from_slice(&encrypted);
    Ok(hex::encode(result))
}

/// Verifies a service-specific glo APDU and returns (frame_counter, plaintext).
pub fn decrypt_glo_apdu(
    system_title: &str,
    encryption_key: &str,
    authentication_key: &str,
    ciphered_apdu: &str,
) -> Result<(String, String), CryptoError> {
    decrypt_glo_apdu_inner(
        system_title,
        encryption_key,
        authentication_key,
        ciphered_apdu,
        None,
    )
}

/// Decrypts a glo APDU and rejects counters at or below `last_counter`.
pub fn decrypt_glo_apdu_with_last_counter(
    system_title: &str,
    encryption_key: &str,
    authentication_key: &str,
    ciphered_apdu: &str,
    last_counter: &str,
) -> Result<(String, String), CryptoError> {
    decrypt_glo_apdu_inner(
        system_title,
        encryption_key,
        authentication_key,
        ciphered_apdu,
        Some(last_counter),
    )
}

fn check_last_counter(counter: &str, last_counter: Option<&str>) -> Result<(), CryptoError> {
    if let Some(last_counter) = last_counter {
        let previous = decode_exact::<4>(last_counter, "last_counter", "exactly 4 bytes")?;
        let current = decode_exact::<4>(counter, "frame_counter", "exactly 4 bytes")?;
        if current <= previous {
            return Err(CryptoError::InvalidApdu(
                "frame counter must exceed last_counter",
            ));
        }
    }
    Ok(())
}

fn decrypt_glo_apdu_inner(
    system_title: &str,
    encryption_key: &str,
    authentication_key: &str,
    ciphered_apdu: &str,
    last_counter: Option<&str>,
) -> Result<(String, String), CryptoError> {
    let data = decode(ciphered_apdu, "ciphered_apdu")?;
    let expected_tag =
        data.first()
            .and_then(|byte| plain_tag(*byte))
            .ok_or(CryptoError::InvalidApdu(
                "unsupported global ciphering service tag",
            ))?;
    let (length, offset) = decode_axdr_length(&data)?;
    if length != data.len() - offset || length < 18 {
        return Err(CryptoError::InvalidApdu("invalid body length"));
    }
    if data[offset] != 0x30 {
        return Err(CryptoError::InvalidApdu(
            "only suite 0 authenticated encryption (0x30) is supported",
        ));
    }
    let counter = hex::encode(&data[offset + 1..offset + 5]);
    let plaintext = decrypt_apdu(
        system_title,
        &counter,
        encryption_key,
        authentication_key,
        &hex::encode(&data[offset + 5..]),
    )?;
    if decode(&plaintext, "plaintext")?.first() != Some(&expected_tag) {
        return Err(CryptoError::InvalidApdu(
            "ciphered tag does not match plaintext service",
        ));
    }
    check_last_counter(&counter, last_counter)?;
    Ok((counter, plaintext))
}

/// Authenticates a suite 0 service-specific glo APDU without encrypting it.
pub fn authenticate_glo_apdu(
    system_title: &str,
    frame_counter: &str,
    encryption_key: &str,
    authentication_key: &str,
    plaintext: &str,
) -> Result<String, CryptoError> {
    let apdu = decode(plaintext, "plaintext")?;
    let tag = apdu
        .first()
        .and_then(|byte| glo_tag(*byte))
        .ok_or(CryptoError::InvalidApdu(
            "unsupported plaintext service tag",
        ))?;
    let (nonce, key, auth_key) = parameters(
        system_title,
        frame_counter,
        encryption_key,
        authentication_key,
    )?;
    let cipher = Aes128Gcm12::new_from_slice(&key).expect("validated AES-128 key");
    let mut empty = [];
    let auth_tag = cipher
        .encrypt_inout_detached(
            &Nonce::<U12>::from(nonce),
            &aad(0x10, &auth_key, &apdu),
            empty.as_mut_slice().into(),
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    let body_length = 1 + 4 + apdu.len() + auth_tag.len();
    let length = encode_axdr_length(body_length)?;
    let mut result = Vec::with_capacity(1 + length.len() + body_length);
    result.push(tag);
    result.extend_from_slice(&length);
    result.push(0x10);
    result.extend_from_slice(&nonce[8..]);
    result.extend_from_slice(&apdu);
    result.extend_from_slice(&auth_tag);
    Ok(hex::encode(result))
}

/// Verifies an authentication-only glo APDU and returns (frame_counter, APDU).
pub fn verify_glo_apdu(
    system_title: &str,
    encryption_key: &str,
    authentication_key: &str,
    authenticated_apdu: &str,
) -> Result<(String, String), CryptoError> {
    verify_glo_apdu_inner(
        system_title,
        encryption_key,
        authentication_key,
        authenticated_apdu,
        None,
    )
}

/// Verifies an authentication-only glo APDU and rejects old counters.
pub fn verify_glo_apdu_with_last_counter(
    system_title: &str,
    encryption_key: &str,
    authentication_key: &str,
    authenticated_apdu: &str,
    last_counter: &str,
) -> Result<(String, String), CryptoError> {
    verify_glo_apdu_inner(
        system_title,
        encryption_key,
        authentication_key,
        authenticated_apdu,
        Some(last_counter),
    )
}

fn verify_glo_apdu_inner(
    system_title: &str,
    encryption_key: &str,
    authentication_key: &str,
    authenticated_apdu: &str,
    last_counter: Option<&str>,
) -> Result<(String, String), CryptoError> {
    let data = decode(authenticated_apdu, "authenticated_apdu")?;
    let expected_tag =
        data.first()
            .and_then(|byte| plain_tag(*byte))
            .ok_or(CryptoError::InvalidApdu(
                "unsupported global ciphering service tag",
            ))?;
    let (length, offset) = decode_axdr_length(&data)?;
    if length != data.len() - offset || length < 18 {
        return Err(CryptoError::InvalidApdu("invalid body length"));
    }
    if data[offset] != 0x10 {
        return Err(CryptoError::InvalidApdu(
            "only suite 0 authentication-only (0x10) is supported",
        ));
    }
    let counter = hex::encode(&data[offset + 1..offset + 5]);
    let apdu_end = data.len() - 12;
    let apdu = &data[offset + 5..apdu_end];
    let auth_tag =
        Tag::<U12>::try_from(&data[apdu_end..]).expect("validated 12-byte authentication tag");
    let (nonce, key, auth_key) =
        parameters(system_title, &counter, encryption_key, authentication_key)?;
    let cipher = Aes128Gcm12::new_from_slice(&key).expect("validated AES-128 key");
    let mut empty = [];
    cipher
        .decrypt_inout_detached(
            &Nonce::<U12>::from(nonce),
            &aad(0x10, &auth_key, apdu),
            empty.as_mut_slice().into(),
            &auth_tag,
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    if apdu.first() != Some(&expected_tag) {
        return Err(CryptoError::InvalidApdu(
            "ciphered tag does not match plaintext service",
        ));
    }
    check_last_counter(&counter, last_counter)?;
    Ok((counter, hex::encode(apdu)))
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

    #[test]
    fn green_book_table_40_complete_glo_get_request() {
        const COMPLETE: &str = "C81E3001234567411312FF935A47566827C467BC7D825C3BE4A77C3FCC056B6B";
        assert_eq!(
            encrypt_glo_apdu(TITLE, COUNTER, EK, AK, APDU).unwrap(),
            COMPLETE.to_lowercase()
        );
        assert_eq!(
            decrypt_glo_apdu(TITLE, EK, AK, COMPLETE),
            Ok((COUNTER.to_lowercase(), APDU.to_lowercase()))
        );
    }

    #[test]
    fn glo_rejects_malformed_envelopes_and_tag() {
        const COMPLETE: &str = "C81E3001234567411312FF935A47566827C467BC7D825C3BE4A77C3FCC056B6B";
        let invalid = [
            format!("C81D{}", &COMPLETE[4..]),
            format!("C880{}", &COMPLETE[4..]),
            format!("C8811E{}", &COMPLETE[4..]),
            format!("C81E20{}", &COMPLETE[6..]),
            format!("C91E{}", &COMPLETE[4..]),
            COMPLETE[..COMPLETE.len() - 2].to_owned(),
            format!("{COMPLETE}00"),
        ];
        for value in invalid {
            assert!(decrypt_glo_apdu(TITLE, EK, AK, &value).is_err());
        }
        let altered = format!("{}00", &COMPLETE[..COMPLETE.len() - 2]);
        assert_eq!(
            decrypt_glo_apdu(TITLE, EK, AK, &altered),
            Err(CryptoError::AuthenticationFailed)
        );
        let changed_counter = format!("{}66{}", &COMPLETE[..12], &COMPLETE[14..]);
        assert_eq!(
            decrypt_glo_apdu(TITLE, EK, AK, &changed_counter),
            Err(CryptoError::AuthenticationFailed)
        );
        assert!(encrypt_glo_apdu(TITLE, COUNTER, EK, AK, "D001").is_err());
    }

    #[test]
    fn glo_encodes_long_axdr_lengths() {
        let apdu = format!("C0{}", "00".repeat(127));
        let complete = encrypt_glo_apdu(TITLE, COUNTER, EK, AK, &apdu).unwrap();
        assert!(complete.starts_with("c881913001234567"));
        assert_eq!(
            decrypt_glo_apdu(TITLE, EK, AK, &complete),
            Ok((COUNTER.to_lowercase(), apdu.to_lowercase()))
        );
        let larger_apdu = format!("C4{}", "00".repeat(239));
        let larger = encrypt_glo_apdu(TITLE, "01234568", EK, AK, &larger_apdu).unwrap();
        assert!(larger.starts_with("cc8201013001234568"));
        assert_eq!(
            decrypt_glo_apdu(TITLE, EK, AK, &larger),
            Ok(("01234568".to_owned(), larger_apdu.to_lowercase()))
        );
    }

    #[test]
    fn green_book_table_40_authentication_only_glo_get_request() {
        const COMPLETE: &str = "C81E1001234567C0010000080000010000FF020006725D910F9221D263877516";
        assert_eq!(
            authenticate_glo_apdu(TITLE, COUNTER, EK, AK, APDU).unwrap(),
            COMPLETE.to_lowercase()
        );
        assert_eq!(
            verify_glo_apdu(TITLE, EK, AK, COMPLETE),
            Ok((COUNTER.to_lowercase(), APDU.to_lowercase()))
        );
        assert!(decrypt_glo_apdu(TITLE, EK, AK, COMPLETE).is_err());
    }

    #[test]
    fn authentication_only_glo_rejects_tampering_and_malformed_envelopes() {
        const COMPLETE: &str = "C81E1001234567C0010000080000010000FF020006725D910F9221D263877516";
        for value in [
            format!("C81D{}", &COMPLETE[4..]),
            format!("C880{}", &COMPLETE[4..]),
            format!("C8811E{}", &COMPLETE[4..]),
            format!("C81E30{}", &COMPLETE[6..]),
            format!("C91E{}", &COMPLETE[4..]),
            COMPLETE[..COMPLETE.len() - 2].to_owned(),
            format!("{COMPLETE}00"),
        ] {
            assert!(verify_glo_apdu(TITLE, EK, AK, &value).is_err());
        }
        let changed_apdu = format!("{}02{}", &COMPLETE[..16], &COMPLETE[18..]);
        let changed_tag = format!("{}00", &COMPLETE[..COMPLETE.len() - 2]);
        let changed_counter = format!("{}66{}", &COMPLETE[..12], &COMPLETE[14..]);
        for value in [changed_apdu, changed_tag, changed_counter] {
            assert_eq!(
                verify_glo_apdu(TITLE, EK, AK, &value),
                Err(CryptoError::AuthenticationFailed)
            );
        }
        assert!(authenticate_glo_apdu(TITLE, COUNTER, EK, AK, "D001").is_err());
    }

    #[test]
    fn authentication_only_glo_encodes_long_axdr_lengths() {
        let apdu = format!("C0{}", "00".repeat(127));
        let complete = authenticate_glo_apdu(TITLE, COUNTER, EK, AK, &apdu).unwrap();
        assert!(complete.starts_with("c881911001234567"));
        assert_eq!(
            verify_glo_apdu(TITLE, EK, AK, &complete),
            Ok((COUNTER.to_lowercase(), apdu.to_lowercase()))
        );
        let larger_apdu = format!("C4{}", "00".repeat(239));
        let larger = authenticate_glo_apdu(TITLE, "01234568", EK, AK, &larger_apdu).unwrap();
        assert!(larger.starts_with("cc8201011001234568"));
        assert_eq!(
            verify_glo_apdu(TITLE, EK, AK, &larger),
            Ok(("01234568".to_owned(), larger_apdu.to_lowercase()))
        );
    }

    #[test]
    fn glo_receivers_reject_replayed_and_out_of_order_counters() {
        let cases = [
            (
                encrypt_glo_apdu(TITLE, COUNTER, EK, AK, APDU).unwrap(),
                decrypt_glo_apdu_with_last_counter
                    as fn(&str, &str, &str, &str, &str) -> Result<(String, String), CryptoError>,
            ),
            (
                authenticate_glo_apdu(TITLE, COUNTER, EK, AK, APDU).unwrap(),
                verify_glo_apdu_with_last_counter
                    as fn(&str, &str, &str, &str, &str) -> Result<(String, String), CryptoError>,
            ),
        ];
        for (complete, receive) in cases {
            assert_eq!(
                receive(TITLE, EK, AK, &complete, "01234566"),
                Ok((COUNTER.to_lowercase(), APDU.to_lowercase()))
            );
            for last in [COUNTER, "01234568"] {
                assert_eq!(
                    receive(TITLE, EK, AK, &complete, last),
                    Err(CryptoError::InvalidApdu(
                        "frame counter must exceed last_counter"
                    ))
                );
            }
            assert!(matches!(
                receive(TITLE, EK, AK, &complete, "012345"),
                Err(CryptoError::InvalidLength {
                    field: "last_counter",
                    ..
                })
            ));
            assert_eq!(
                receive(TITLE, EK, AK, &complete, "not-hex"),
                Err(CryptoError::InvalidHex("last_counter"))
            );
            let tampered = format!("{}00", &complete[..complete.len() - 2]);
            assert_eq!(
                receive(TITLE, EK, AK, &tampered, COUNTER),
                Err(CryptoError::AuthenticationFailed)
            );
        }
    }
}
