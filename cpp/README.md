# DLMS Crypto Tool for C++

A C++20 library and command-line tool for DLMS/COSEM security suite 0 authenticated encryption and HLS-GMAC authentication.

## Requirements

- CMake 3.25 or newer
- A C++20 compiler
- OpenSSL 3 or newer (`libcrypto`)
- vcpkg for the Windows/MSVC build

The project has been built and tested on Windows x64 with MSVC and MinGW, and on Ubuntu 26, Debian 13, and Arch Linux x86_64. Debian and Arch Linux packages have also been built and tested on their respective systems.

## Prebuilt CLI packages

The [v0.1.0 GitHub release](https://github.com/ric-geek/dlms-encrypt-decrypt-tool/releases/tag/v0.1.0) provides a Windows x64 ZIP, separate `.deb` packages for Ubuntu 26.04 and Debian 13, and an Arch Linux x86_64 package.

The Windows ZIP contains `dlmscli.exe`, its required OpenSSL DLLs, and license notices. Extract the entire ZIP and run `dlmscli.exe` from that directory so the DLLs remain beside the executable.

Install the `.deb` built for your distribution with `sudo apt install ./<package-file>.deb`. Install the Arch package with `sudo pacman -U ./<package-file>.pkg.tar.zst`. The Linux packages install `dlmscli` under `/usr/bin` and declare their OpenSSL runtime dependency.

## Build with CLion and MSVC

1. Open the `cpp` directory as a CMake project in CLion.
2. Select a **Visual Studio** toolchain with the x64 architecture.
3. Configure vcpkg for the CMake profile. The `vcpkg.json` manifest installs OpenSSL. Set `CMAKE_TOOLCHAIN_FILE` to `<vcpkg-root>/scripts/buildsystems/vcpkg.cmake` and `VCPKG_TARGET_TRIPLET` to `x64-windows`.
4. Reload CMake, then build the `dlmscli` and `dlms_crypto_tests` targets.
5. Run `dlms_crypto_tests`, or run `ctest --test-dir <build-directory> --output-on-failure` if CTest is available in your terminal.

The CMake project uses `OpenSSL::Crypto` and does not require a separate Visual Studio project file.

## Build on Linux

Install a C++20 compiler, CMake 3.25 or newer, and OpenSSL development files. From the repository root, run:

```sh
cmake -S cpp -B cpp/build/linux-release -DCMAKE_BUILD_TYPE=Release
cmake --build cpp/build/linux-release --parallel
ctest --test-dir cpp/build/linux-release --output-on-failure
```

### Debian package

On Debian or Ubuntu, install the `file` utility as well as the build requirements. To build a package for the system on which you are running:

```sh
cmake -S cpp -B cpp/build/linux-deb -DCMAKE_BUILD_TYPE=Release -DDLMS_ENABLE_DEB=ON
cmake --build cpp/build/linux-deb --parallel
ctest --test-dir cpp/build/linux-deb --output-on-failure
cd cpp/build/linux-deb
cpack -G DEB -B package-debian
```

The package is written to `package-debian/`. Its runtime dependencies are detected on the build system, so build it separately on each target distribution.

### Arch Linux package

The `cpp/packaging/arch/PKGBUILD` builds the package from the `cpp-v0.1.0` tag. Run from the repository root:

```sh
cd cpp/packaging/arch
makepkg -s
sudo pacman -U ./dlms-crypto-tool-0.1.0-1-x86_64.pkg.tar.zst
```

Run `makepkg` as a regular user. The package installs `dlmscli` under `/usr/bin`.

## Command-line interface

All input values are hexadecimal. Results are printed as lowercase hexadecimal without labels.

```text
dlmscli key
dlmscli encrypt <system_title> <frame_counter> <encryption_key> <authentication_key> [apdu] [--infile <path>] [--outfile <path>]
dlmscli decrypt <system_title> <frame_counter> <encryption_key> <authentication_key> [ciphertext_and_tag] [--infile <path>] [--outfile <path>]
dlmscli auth <system_title> <frame_counter> <encryption_key> <authentication_key> <challenge> [--outfile <path>]
```

`key` generates a random 16-byte encryption key. `encrypt` returns ciphertext followed by a 12-byte authentication tag. `decrypt` verifies the tag before returning the APDU. `auth` returns a 12-byte HLS-GMAC tag.

The system title must be 8 bytes, the frame counter 4 bytes, and each key 16 bytes. The challenge must contain 8–64 bytes.

For `encrypt` and `decrypt`, provide either the final positional input or `--infile`. The file must contain hexadecimal text. Use `--outfile` to write the result to a text file.

Never reuse the same system title and frame counter with the same encryption key for encryption.

### Green Book example

The following authenticated encryption example comes from Table 40 of the corrected Green Book, Eighth Edition:

```text
dlmscli encrypt 4D4D4D0000BC614E 01234567 000102030405060708090A0B0C0D0E0F D0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF C0010000080000010000FF0200
```

Expected output:

```text
411312ff935a47566827c467bc7d825c3be4a77c3fcc056b6b
```

## C++ API

Include `dlms_crypto_tool/crypto.hpp` and link against the `dlms_crypto` CMake target. The `dlms_crypto_tool` namespace exposes `generate_key`, `encrypt_apdu`, `decrypt_apdu`, and `auth_apdu`. Cryptographic functions accept hexadecimal text and return lowercase hexadecimal text. Invalid input and authentication failures raise standard C++ exceptions.

## Tests

The `dlms_crypto_tests` target checks authenticated encryption and decryption against Table 40, client and server HLS-GMAC against Table 43, and rejection of a modified authentication tag.

## License

GPL-3.0-only. See `LICENSE`.
