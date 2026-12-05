# DLMS Crypto Tool for C#

A .NET 10 library and command-line tool for DLMS/COSEM security suite 0 authenticated encryption and HLS-GMAC authentication. The prebuilt CLI is distributed for Windows x64 and Linux x64.

## Build and test

The source build requires a .NET SDK that supports `net10.0`. From this directory, run:

```powershell
dotnet build .\DlmsCryptoTool.slnx
dotnet test .\DlmsCryptoTool.slnx
```

The test project checks authenticated encryption and decryption against Table 40 of the corrected Green Book, Eighth Edition, client and server HLS-GMAC against Table 43, and rejection of a modified authentication tag.

## Publish for Windows x64

```powershell
dotnet publish .\src\DlmsCli\DlmsCli.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:PublishTrimmed=false -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=None -o .\build\win-x64
```

The executable is `build\win-x64\dlmscli.exe`.

## Publish for Linux x64

```sh
dotnet publish ./src/DlmsCli/DlmsCli.csproj -c Release -r linux-x64 --self-contained true -p:PublishSingleFile=true -p:PublishTrimmed=false -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=None -o ./build/linux-x64
```

The executable is `build/linux-x64/dlmscli`. Run it as `./build/linux-x64/dlmscli` from this directory.

Both published executables include the .NET runtime, so a separate .NET installation is not required to run them. The `build/` directory is ignored by Git.

## Command-line interface

All input values are hexadecimal. Results are printed as lowercase hexadecimal without labels.

The commands below show the Windows executable name. On Linux, use `dlmscli` instead of `dlmscli.exe`.

```text
dlmscli.exe key
dlmscli.exe encrypt <system_title> <frame_counter> <encryption_key> <authentication_key> [apdu] [--infile <path>] [--outfile <path>]
dlmscli.exe decrypt <system_title> <frame_counter> <encryption_key> <authentication_key> [ciphertext_and_tag] [--infile <path>] [--outfile <path>]
dlmscli.exe auth <system_title> <frame_counter> <encryption_key> <authentication_key> <challenge> [--outfile <path>]
dlmscli.exe --help
```

`key` generates a random 16-byte encryption key. `encrypt` returns ciphertext followed by a 12-byte authentication tag. `decrypt` verifies the tag before returning the APDU. `auth` returns a 12-byte HLS-GMAC tag.

The system title must be 8 bytes, the frame counter 4 bytes, and each key 16 bytes. The challenge must contain 8–64 bytes. For `encrypt` and `decrypt`, provide either the final positional input or `--infile`, which reads hexadecimal text from a file. `--outfile` writes the result to a text file.

Never reuse the same system title and frame counter with the same encryption key for encryption.

### Green Book example

```powershell
.\build\win-x64\dlmscli.exe encrypt 4D4D4D0000BC614E 01234567 000102030405060708090A0B0C0D0E0F D0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF C0010000080000010000FF0200
```

Expected output:

```text
411312ff935a47566827c467bc7d825c3be4a77c3fcc056b6b
```

## C# API

Reference `src/DlmsCryptoTool/DlmsCryptoTool.csproj` from another .NET project. `DlmsCryptoTool.DlmsCrypto` exposes `GenerateKey`, `EncryptApdu`, `DecryptApdu`, and `AuthApdu`. Cryptographic methods accept hexadecimal strings and return lowercase hexadecimal strings. Invalid input and authentication failures raise exceptions.

## Licenses

This project is licensed under GPL-3.0-only; see the repository's root `LICENSE`. It uses [BouncyCastle.Cryptography](https://www.nuget.org/packages/BouncyCastle.Cryptography/) 2.7.0, which is licensed under MIT. Include its license notice when distributing the published binary.
