# DLMS Crypto Tool for Java

A Java 25 library and command-line tool for DLMS/COSEM security suite 0 authenticated encryption and HLS-GMAC authentication. The executable JAR runs on Windows, Linux and macOS with a compatible Java runtime.

## Build and test

From the `java/` directory, run:

### Windows

```powershell
.\gradlew.bat :app:build
```

### Linux and macOS

```sh
./gradlew :app:build
```

The build produces `app/build/libs/dlms-crypto-tool-java-0.1.0.jar`. The JAR has no external runtime dependencies.

The tests cover authenticated encryption and decryption from Table 40 of the corrected Green Book, Eighth Edition; client and server HLS-GMAC from Table 43; and rejection of a modified authentication tag.

## Command-line interface

All input values are hexadecimal. Results are printed as lowercase hexadecimal without labels.

```text
java -jar dlms-crypto-tool-java-0.1.0.jar key
java -jar dlms-crypto-tool-java-0.1.0.jar encrypt <system_title> <frame_counter> <encryption_key> <authentication_key> [apdu] [--infile <path>] [--outfile <path>]
java -jar dlms-crypto-tool-java-0.1.0.jar decrypt <system_title> <frame_counter> <encryption_key> <authentication_key> [ciphertext_and_tag] [--infile <path>] [--outfile <path>]
java -jar dlms-crypto-tool-java-0.1.0.jar auth <system_title> <frame_counter> <encryption_key> <authentication_key> <challenge> [--outfile <path>]
java -jar dlms-crypto-tool-java-0.1.0.jar --help
```

`key` generates a random 16-byte key. `encrypt` returns ciphertext followed by a 12-byte authentication tag. `decrypt` verifies the tag before returning the APDU. `auth` returns a 12-byte HLS-GMAC tag.

The system title must be 8 bytes, the frame counter 4 bytes, and each key 16 bytes. The challenge must contain 8–64 bytes. For `encrypt` and `decrypt`, provide either the final positional input or `--infile`, which reads hexadecimal text from a UTF-8 file. `--outfile` writes the result to a UTF-8 text file.

Never reuse the same system title and frame counter with the same encryption key for encryption.

### Green Book example

Run this command from the `java/` directory after building:

```powershell
java -jar .\app\build\libs\dlms-crypto-tool-java-0.1.0.jar encrypt 4D4D4D0000BC614E 01234567 000102030405060708090A0B0C0D0E0F D0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF C0010000080000010000FF0200
```

Expected output:

```text
411312ff935a47566827c467bc7d825c3be4a77c3fcc056b6b
```

## Java API

`io.github.ricgeek.dlmscrypto.DlmsCrypto` provides `generateKey`, `encryptApdu`, `decryptApdu`, and `authApdu`. Cryptographic methods accept hexadecimal strings and return lowercase hexadecimal strings. Invalid input raises `IllegalArgumentException`; cryptographic failures raise `GeneralSecurityException`.

## License

This project is licensed under GPL-3.0-only. See the repository's root `LICENSE`.