# DLMS Crypto Tool for Rust

A Rust library and command-line tool for DLMS/COSEM security suite 0 authenticated encryption and HLS-GMAC authentication.

## Build and test

From the repository root:

```sh
cargo test --manifest-path rust/Cargo.toml
cargo build --release --manifest-path rust/Cargo.toml
```

The executable is `rust/target/release/dlmscli` (`dlmscli.exe` on Windows).

## Command-line interface

All inputs are hexadecimal. Results are lowercase hexadecimal.

```text
dlmscli key
dlmscli encrypt <system_title> <frame_counter> <encryption_key> <authentication_key> [apdu] [--infile <path> | --infile-bin <path>] [--outfile <path> | --outfile-bin <path>]
dlmscli decrypt <system_title> <frame_counter> <encryption_key> <authentication_key> [ciphertext_and_tag] [--infile <path> | --infile-bin <path>] [--outfile <path> | --outfile-bin <path>]
dlmscli encrypt-glo <system_title> <frame_counter> <encryption_key> <authentication_key> [apdu] [--infile <path> | --infile-bin <path>] [--outfile <path> | --outfile-bin <path>]
dlmscli decrypt-glo <system_title> <encryption_key> <authentication_key> [ciphered_apdu] [--infile <path> | --infile-bin <path>] [--outfile <path> | --outfile-bin <path>] [--last-counter <hex>]
dlmscli authenticate-glo <system_title> <frame_counter> <encryption_key> <authentication_key> [apdu] [--infile <path> | --infile-bin <path>] [--outfile <path> | --outfile-bin <path>]
dlmscli verify-glo <system_title> <encryption_key> <authentication_key> [authenticated_apdu] [--infile <path> | --infile-bin <path>] [--outfile <path> | --outfile-bin <path>] [--last-counter <hex>]
dlmscli auth <system_title> <frame_counter> <encryption_key> <authentication_key> <challenge> [--outfile <path>]
dlmscli verify-auth <system_title> <frame_counter> <encryption_key> <authentication_key> <challenge> <tag>
```

`key` generates a random 16-byte key. `encrypt` appends a 12-byte authentication tag. `decrypt` verifies the tag before returning the APDU. `auth` returns a 12-byte HLS-GMAC tag.

`verify-auth` checks a received HLS-GMAC tag. It prints `valid` with exit code 0 or `invalid` with exit code 1. Malformed input prints an error to stderr and exits with code 1.

`encrypt-glo` builds a complete service-specific global ciphering APDU for security suite 0 authenticated encryption (`0x30`). `decrypt-glo` verifies the tag and prints the plaintext APDU. Supported plaintext service tags are `C0`–`C5` and `C7`; their glo tags are `C8`–`CD` and `CF`. The sender's system title is supplied separately. Applications must store the returned frame counter and reject replayed messages.

`authenticate-glo` builds an authentication-only (`0x10`) envelope. The APDU stays in plaintext and is covered by a 12-byte authentication tag. `verify-glo` verifies that tag and prints the APDU. Use `decrypt-glo` for `0x30` envelopes.

On `decrypt-glo` and `verify-glo`, `--last-counter` takes the last accepted 4-byte hexadecimal counter. A message with counter `01234567` passes with `--last-counter 01234566` and fails with `--last-counter 01234567`. Keep the last accepted counter per sender and key across runs and update it after accepting a message; the CLI does not store it.

The system title must be 8 bytes, the frame counter 4 bytes, and each key 16 bytes. The challenge must contain 8–64 bytes. For the six APDU commands, supply exactly one of the final positional input, `--infile` for hexadecimal text, or `--infile-bin` for raw bytes. Use `--outfile` for hexadecimal text or `--outfile-bin` for raw bytes, never both. Binary output has no newline.

For example, to wrap a binary APDU and recover it:

```sh
dlmscli encrypt-glo <system_title> <frame_counter> <encryption_key> <authentication_key> --infile-bin request.bin --outfile-bin request.glo.bin
dlmscli decrypt-glo <system_title> <encryption_key> <authentication_key> --infile-bin request.glo.bin --outfile-bin recovered.bin
```

Never reuse the same system title and frame counter with the same encryption key for encryption.

## Green Book example

Table 40 of the corrected Green Book, Eighth Edition:

```text
dlmscli encrypt 4D4D4D0000BC614E 01234567 000102030405060708090A0B0C0D0E0F D0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF C0010000080000010000FF0200
```

Expected output:

```text
411312ff935a47566827c467bc7d825c3be4a77c3fcc056b6b
```

For the complete Table 40 glo-get-request, use `encrypt-glo` with the same arguments. Expected output is `c81e3001234567411312ff935a47566827c467bc7d825c3be4a77c3fcc056b6b`.

For the authentication-only variant, use `authenticate-glo`. Expected output is `c81e1001234567c0010000080000010000ff020006725d910f9221d263877516`.

## Library API

The crate exports `generate_key`, `encrypt_apdu`, `decrypt_apdu`, `auth_apdu`, `verify_auth_apdu`, `encrypt_glo_apdu`, `decrypt_glo_apdu`, `authenticate_glo_apdu`, `verify_glo_apdu`, `decrypt_glo_apdu_with_last_counter`, `verify_glo_apdu_with_last_counter`, and `CryptoError`. Functions accept hexadecimal strings. The receiving functions return `Result<(String, String), CryptoError>` containing the frame counter and APDU. The new functions take the last accepted counter as a final 4-byte hexadecimal argument and return `CryptoError::InvalidApdu` for an equal or older authenticated counter. Existing functions retain their previous behavior. HLS-GMAC verification returns `Result<bool, CryptoError>`; generation operations return `Result<String, CryptoError>`.

The tests cover the raw and complete APDU vectors in Table 40, both client and server vectors from Table 43, HLS-GMAC verification, malformed envelopes, and altered authentication tags.

## License

GPL-3.0-only. See `LICENSE`.
