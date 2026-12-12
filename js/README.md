# DLMS Crypto Tool for Node.js

A Node.js library and command-line tool for DLMS/COSEM security suite 0 authenticated encryption and HLS-GMAC authentication.

## Requirements

- Node.js 24 or newer

The package has no external runtime dependencies.

## Installation

Install the CLI globally:

```sh
npm install -g dlms-crypto-tool
```

Or install the library in a Node.js project:

```sh
npm install dlms-crypto-tool
```

## Command-line interface

All input values are hexadecimal. Results are printed as lowercase hexadecimal without labels.

```text
dlmscli key
dlmscli encrypt <system_title> <frame_counter> <encryption_key> <authentication_key> [apdu] [--infile <path>] [--outfile <path>]
dlmscli decrypt <system_title> <frame_counter> <encryption_key> <authentication_key> [ciphertext_and_tag] [--infile <path>] [--outfile <path>]
dlmscli encrypt-glo <system_title> <frame_counter> <encryption_key> <authentication_key> [apdu] [--infile <path>] [--outfile <path>]
dlmscli decrypt-glo <system_title> <encryption_key> <authentication_key> [ciphered_apdu] [--infile <path>] [--outfile <path>]
dlmscli auth <system_title> <frame_counter> <encryption_key> <authentication_key> <challenge> [--outfile <path>]
dlmscli verify-auth <system_title> <frame_counter> <encryption_key> <authentication_key> <challenge> <tag>
```

`key` generates a random 16-byte encryption key. `encrypt` returns ciphertext followed by a 12-byte authentication tag. `decrypt` verifies the tag before returning the APDU. `auth` returns a 12-byte HLS-GMAC tag.

`verify-auth` checks the received HLS-GMAC tag. It prints `valid` with exit code 0 or `invalid` with exit code 1. Malformed input prints an error to stderr and exits with code 1.

`encrypt-glo` creates a complete service-specific glo APDU with security control `0x30`; `decrypt-glo` verifies it and prints the plaintext APDU. Supported plaintext service tags are `C0`–`C5` and `C7`, with glo tags `C8`–`CD` and `CF`. Supply the sender's system title separately. Applications must retain the returned frame counter and reject replayed messages.

The system title must be 8 bytes, the frame counter 4 bytes, and each key 16 bytes. The challenge must contain 8–64 bytes.

For `encrypt`, `decrypt`, `encrypt-glo`, and `decrypt-glo`, use either the final positional input or `--infile`, not both. `--outfile` writes the hexadecimal result to a UTF-8 text file.

### Example: authenticated encryption

This example uses Table 40 of the corrected Green Book, Eighth Edition:

```sh
dlmscli encrypt 4D4D4D0000BC614E 01234567 000102030405060708090A0B0C0D0E0F D0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF C0010000080000010000FF0200
```

Expected output:

```text
411312ff935a47566827c467bc7d825c3be4a77c3fcc056b6b
```

The complete glo-get-request from the same Table 40 is produced with `encrypt-glo` and equals `c81e3001234567411312ff935a47566827c467bc7d825c3be4a77c3fcc056b6b`.

## JavaScript API

```js
const {
  encryptAPDU,
  decryptAPDU,
  authAPDU,
  verifyAuthAPDU,
  encryptGloAPDU,
  decryptGloAPDU,
} = require("dlms-crypto-tool");
```

Each function accepts hexadecimal strings. The encryption and tag generation functions return lowercase hexadecimal; `decryptGloAPDU` returns an object. Invalid input throws an error; decryption also throws if authentication fails.

`verifyAuthAPDU` returns `true` for a valid tag and `false` for a well-formed invalid tag.

`encryptGloAPDU` returns the complete ciphered APDU. `decryptGloAPDU(systemTitle, encryptionKey, authenticationKey, cipheredApdu)` returns `{ frameCounter, apdu }`. Both fields are lowercase hexadecimal strings.

## Tests

From the `js` directory:

```sh
npm test
```

The tests cover the raw and complete APDU vectors in Table 40, the client and server HLS-GMAC vectors in Table 43, malformed envelopes, and modified authentication inputs.

## License

GPL-3.0-only. See `LICENSE`.
