# DLMS Crypto Tool - Python

Python library and command-line tool for DLMS/COSEM security suite 0 authenticated encryption and HLS-GMAC authentication.

## Requirements

- Python 3.14
- [cryptography](https://pypi.org/project/cryptography/)

## Installation

Install **DLMS Crypto Tool** from PyPI using pip:

```
pip install dlms_crypto_tool
```

## Command-line interface
All input values are hexadecimal. Output is hexadecimal without labels, so it can be used in scripts.

```text
dlmscli key
dlmscli encrypt <system_title> <frame_counter> <encryption_key> <authentication_key> [apdu]
dlmscli decrypt <system_title> <frame_counter> <encryption_key> <authentication_key> [ciphertext_and_tag]
dlmscli encrypt-glo <system_title> <frame_counter> <encryption_key> <authentication_key> [apdu]
dlmscli decrypt-glo <system_title> <encryption_key> <authentication_key> [ciphered_apdu] [--last-counter <hex>]
dlmscli authenticate-glo <system_title> <frame_counter> <encryption_key> <authentication_key> [apdu]
dlmscli verify-glo <system_title> <encryption_key> <authentication_key> [authenticated_apdu] [--last-counter <hex>]
dlmscli auth <system_title> <frame_counter> <encryption_key> <authentication_key> <challenge>
dlmscli verify-auth <system_title> <frame_counter> <encryption_key> <authentication_key> <challenge> <tag>
```

`encrypt` returns the ciphertext followed by a 12-byte authentication tag. `decrypt` verifies that tag before returning the APDU. The system title is 8 bytes, the invocation counter is 4 bytes, and both keys are 16 bytes.

`verify-auth` checks a 12-byte HLS-GMAC tag. It prints `valid` with exit code 0 or `invalid` with exit code 1. Malformed input also exits with code 1 and prints an error to stderr.

`encrypt-glo` wraps a logical-name service APDU in a complete service-specific global ciphering APDU using security control `0x30`. `decrypt-glo` verifies the authentication tag and prints the plaintext APDU. The supported plaintext service tags are `C0`–`C5` and `C7`; corresponding glo tags are `C8`–`CD` and `CF`. The sender's 8-byte system title must be supplied separately because this envelope does not carry it.

`authenticate-glo` creates the same envelope with security control `0x10`: the APDU remains in plaintext and is covered by a 12-byte authentication tag. `verify-glo` checks the tag and prints the authenticated APDU. It rejects `0x30` envelopes; use `decrypt-glo` for those.

For `decrypt-glo` and `verify-glo`, pass `--last-counter` with the last accepted 4-byte hexadecimal counter to reject replayed or older messages. For example, a message with counter `01234567` passes with `--last-counter 01234566` and fails with `--last-counter 01234567`. The check runs after tag verification. Keep the last accepted counter per sender and key across runs and update it after accepting a message; the tool does not store it.

### Example: authenticated encryption

This example uses the Green Book, Eighth Edition corrected, Table 40:

```sh
dlmscli encrypt 4D4D4D0000BC614E 01234567 000102030405060708090A0B0C0D0E0F D0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF C0010000080000010000FF0200
```

Expected output:

```text
411312ff935a47566827c467bc7d825c3be4a77c3fcc056b6b
```

For the complete glo-get-request in the same Table 40, replace `encrypt` with `encrypt-glo`. Expected output:

```text
c81e3001234567411312ff935a47566827c467bc7d825c3be4a77c3fcc056b6b
```

With `authenticate-glo`, the Table 40 authentication-only output is:

```text
c81e1001234567c0010000080000010000ff020006725d910f9221d263877516
```

### File input and output

`encrypt`, `decrypt`, `encrypt-glo`, `decrypt-glo`, `authenticate-glo`, and `verify-glo` accept `--infile` for hexadecimal text or `--infile-bin` for raw bytes instead of the final positional input. Use `--outfile` for hexadecimal text or `--outfile-bin` for raw bytes. Binary output has no newline. Choose exactly one input source and at most one output file. `auth` also supports text `--outfile`.

For example, to wrap a binary APDU and recover it:

```sh
dlmscli encrypt-glo <system_title> <frame_counter> <encryption_key> <authentication_key> --infile-bin request.bin --outfile-bin request.glo.bin
dlmscli decrypt-glo <system_title> <encryption_key> <authentication_key> --infile-bin request.glo.bin --outfile-bin recovered.bin
```

## Python API

```python
from dlms_crypto_tool.crypto import (
    encrypt_apdu, decrypt_apdu, auth_apdu, verify_auth_apdu,
    encrypt_glo_apdu, decrypt_glo_apdu, authenticate_glo_apdu, verify_glo_apdu,
)
```

The functions accept hexadecimal strings. Encryption and tag generation return lowercase hexadecimal strings. Invalid input raises `TypeError` or `ValueError`; an invalid decryption authentication tag raises `cryptography.exceptions.InvalidTag`.

`verify_auth_apdu` returns `True` for a valid tag and `False` for a well-formed invalid tag.

`encrypt_glo_apdu` returns the complete ciphered APDU as lowercase hexadecimal. `decrypt_glo_apdu(system_title, encryption_key, authentication_key, ciphered_apdu)` returns `(frame_counter, plaintext_apdu)`, both lowercase hexadecimal. Invalid envelopes raise `ValueError`; an invalid authentication tag raises `InvalidTag`.

`authenticate_glo_apdu` returns a complete authentication-only APDU. `verify_glo_apdu(system_title, encryption_key, authentication_key, authenticated_apdu)` returns `(frame_counter, apdu)` after tag verification, or raises `InvalidTag` for a modified message.

Both receiving functions accept an optional final `last_counter` argument (4-byte hexadecimal). They raise `ValueError` if the authenticated counter does not exceed it. Existing calls without this argument still return the embedded counter without a replay check.

## Security

Never reuse the same system title and invocation counter with the same encryption key. Keep encryption and authentication keys secret.

## License

GPL-3.0-only. See `LICENSE`.

