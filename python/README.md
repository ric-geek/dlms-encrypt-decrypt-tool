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
dlmscli encrypt <system_title> <frame_counter> <encryption_key> <authentication_key> <apdu>
dlmscli decrypt <system_title> <frame_counter> <encryption_key> <authentication_key> <ciphertext_and_tag>
dlmscli auth <system_title> <frame_counter> <encryption_key> <authentication_key> <challenge>
dlmscli verify-auth <system_title> <frame_counter> <encryption_key> <authentication_key> <challenge> <tag>
```

`encrypt` returns the ciphertext followed by a 12-byte authentication tag. `decrypt` verifies that tag before returning the APDU. The system title is 8 bytes, the invocation counter is 4 bytes, and both keys are 16 bytes.

`verify-auth` checks a 12-byte HLS-GMAC tag. It prints `valid` with exit code 0 or `invalid` with exit code 1. Malformed input also exits with code 1 and prints an error to stderr.

### Example: authenticated encryption

This example uses the Green Book, Eighth Edition corrected, Table 40:

```sh
dlmscli encrypt 4D4D4D0000BC614E 01234567 000102030405060708090A0B0C0D0E0F D0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF C0010000080000010000FF0200
```

Expected output:

```text
411312ff935a47566827c467bc7d825c3be4a77c3fcc056b6b
```

### File input and output

`encrypt` and `decrypt` accept `--infile` instead of the final positional input. `encrypt`, `decrypt`, and `auth` accept `--outfile`. Files contain plain hexadecimal text.

## Python API

```python
from dlms_crypto_tool.crypto import encrypt_apdu, decrypt_apdu, auth_apdu, verify_auth_apdu
```

The functions accept hexadecimal strings. Encryption and tag generation return lowercase hexadecimal strings. Invalid input raises `TypeError` or `ValueError`; an invalid decryption authentication tag raises `cryptography.exceptions.InvalidTag`.

`verify_auth_apdu` returns `True` for a valid tag and `False` for a well-formed invalid tag.

## Security

Never reuse the same system title and invocation counter with the same encryption key. Keep encryption and authentication keys secret.

## License

GPL-3.0-only. See `LICENSE`.

