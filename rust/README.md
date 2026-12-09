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
dlmscli encrypt <system_title> <frame_counter> <encryption_key> <authentication_key> [apdu] [--infile <path>] [--outfile <path>]
dlmscli decrypt <system_title> <frame_counter> <encryption_key> <authentication_key> [ciphertext_and_tag] [--infile <path>] [--outfile <path>]
dlmscli auth <system_title> <frame_counter> <encryption_key> <authentication_key> <challenge> [--outfile <path>]
dlmscli verify-auth <system_title> <frame_counter> <encryption_key> <authentication_key> <challenge> <tag>
```

`key` generates a random 16-byte key. `encrypt` appends a 12-byte authentication tag. `decrypt` verifies the tag before returning the APDU. `auth` returns a 12-byte HLS-GMAC tag.

`verify-auth` checks a received HLS-GMAC tag. It prints `valid` with exit code 0 or `invalid` with exit code 1. Malformed input prints an error to stderr and exits with code 1.

The system title must be 8 bytes, the frame counter 4 bytes, and each key 16 bytes. The challenge must contain 8–64 bytes. For encryption and decryption, supply either the final positional input or `--infile`.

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

## Library API

The crate exports `generate_key`, `encrypt_apdu`, `decrypt_apdu`, `auth_apdu`, `verify_auth_apdu`, and `CryptoError`. Functions accept hexadecimal strings. The verification function returns `Result<bool, CryptoError>`; the others return `Result<String, CryptoError>`.

The tests cover Table 40, both client and server vectors from Table 43, HLS-GMAC verification, and rejection of altered authentication tags.

## License

GPL-3.0-only. See `LICENSE`.
