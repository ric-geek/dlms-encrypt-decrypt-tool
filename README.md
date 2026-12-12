# DLMS Crypto Tool

DLMS/COSEM security suite 0 authenticated encryption and HLS-GMAC tools.

## Supported languages

| Language | Directory | Build tool | Downloads |
| --- | --- | --- | --- |
| 🐍 Python | [`python/`](python/) | uv | [![PyPI downloads](https://pepy.tech/badge/dlms-crypto-tool)](https://pepy.tech/project/dlms-crypto-tool) |
| <img src="https://raw.githubusercontent.com/github/explore/main/topics/nodejs/nodejs.png" alt="Node.js logo" width="20"/> Node.js | [`js/`](js/) | npm | [![npm downloads](https://img.shields.io/npm/dt/dlms-crypto-tool)](https://www.npmjs.com/package/dlms-crypto-tool) |
| <img src="https://cdn.jsdelivr.net/gh/devicons/devicon@master/icons/rust/rust-original.svg" alt="Rust logo" width="20"/> Rust | [`rust/`](rust/) | Cargo | [![crates.io downloads](https://img.shields.io/crates/dv/dlms-crypto-tool?label=crates.io)](https://crates.io/crates/dlms-crypto-tool) [![Windows x64 downloads](https://img.shields.io/github/downloads/ric-geek/dlms-encrypt-decrypt-tool/v0.2.0/dlms-crypto-tool-rust-0.2.0-win-x64.zip?label=Windows%20x64)](https://github.com/ric-geek/dlms-encrypt-decrypt-tool/releases/tag/v0.2.0) [![Linux x64 downloads](https://img.shields.io/github/downloads/ric-geek/dlms-encrypt-decrypt-tool/v0.2.0/dlms-crypto-tool-rust-0.2.0-linux-x64.tar.gz?label=Linux%20x64)](https://github.com/ric-geek/dlms-encrypt-decrypt-tool/releases/tag/v0.2.0) |

Each directory contains installation, build, and usage instructions in its README.

All three implementations provide authenticated encryption, decryption, HLS-GMAC tag generation and verification, and complete service-specific glo APDUs for security suite 0 authenticated encryption. They are tested against the corrected Green Book, Eighth Edition, Table 40 and Table 43 vectors, including the complete glo-get-request from Table 40.

The Rust icon is provided by [Devicon](https://github.com/devicons/devicon) under its [MIT license](https://github.com/devicons/devicon/blob/master/LICENSE). The names and logos identify the respective technologies and do not imply endorsement.
