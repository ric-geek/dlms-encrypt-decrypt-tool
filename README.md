# DLMS Crypto Tool

DLMS/COSEM security suite 0 authenticated encryption and HLS-GMAC tools.

## Supported languages

| Language | Directory | Build tool | Downloads |
| --- | --- | --- | --- |
| 🐍 Python | [`python/`](python/) | uv | [![PyPI downloads](https://pepy.tech/badge/dlms-crypto-tool)](https://pepy.tech/project/dlms-crypto-tool) |
| <img src="https://raw.githubusercontent.com/github/explore/main/topics/nodejs/nodejs.png" alt="Node.js logo" width="20"/> Node.js | [`js/`](js/) | npm | [![npm downloads](https://img.shields.io/npm/dt/dlms-crypto-tool)](https://www.npmjs.com/package/dlms-crypto-tool) |
| <img src="https://cdn.jsdelivr.net/gh/devicons/devicon@master/icons/rust/rust-original.svg" alt="Rust logo" width="20"/> Rust | [`rust/`](rust/) | Cargo | [![crates.io downloads](https://img.shields.io/crates/dv/dlms-crypto-tool?label=crates.io)](https://crates.io/crates/dlms-crypto-tool) [![Windows x64 downloads](https://img.shields.io/github/downloads/ric-geek/dlms-encrypt-decrypt-tool/v0.6.0/dlms-crypto-tool-rust-0.6.0-win-x64.zip?label=Windows%20x64)](https://github.com/ric-geek/dlms-encrypt-decrypt-tool/releases/tag/v0.6.0) [![Linux x64 downloads](https://img.shields.io/github/downloads/ric-geek/dlms-encrypt-decrypt-tool/v0.6.0/dlms-crypto-tool-rust-0.6.0-linux-x64.tar.gz?label=Linux%20x64)](https://github.com/ric-geek/dlms-encrypt-decrypt-tool/releases/tag/v0.6.0) |

Each directory contains installation, build, and usage instructions in its README.

All three implementations provide authenticated encryption, decryption, HLS-GMAC tag generation and verification, and complete service-specific glo APDUs for security suite 0 authenticated encryption (`0x30`) and authentication-only (`0x10`). Their APDU commands accept hexadecimal text or raw binary files. They are tested against the corrected Green Book, Eighth Edition, Table 40 and Table 43 vectors, including both complete glo-get-requests from Table 40.

The project uses `0.MINOR.PATCH` during initial development: a new compatible feature increases MINOR; a compatible fix increases PATCH. Version `0.6.0` adds binary file input and output to the APDU commands. The public API may still change before `1.0.0`.

The Rust icon is provided by [Devicon](https://github.com/devicons/devicon) under its [MIT license](https://github.com/devicons/devicon/blob/master/LICENSE). The names and logos identify the respective technologies and do not imply endorsement.
