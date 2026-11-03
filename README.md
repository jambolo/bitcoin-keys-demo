# Bitcoin Keys Demo

[![CI](https://github.com/jambolo/bitcoin-keys-demo/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/jambolo/bitcoin-keys-demo/actions/workflows/ci.yml)
[![codecov](https://codecov.io/gh/jambolo/bitcoin-keys-demo/branch/main/graph/badge.svg)](https://codecov.io/gh/jambolo/bitcoin-keys-demo)

An interactive Bitcoin cryptography demo for exploring key generation, encoding, and address derivation. Everything runs in the browser; nothing is sent over the network.

> **Demo only.** Treat every key and seed phrase shown here as compromised. Never use them to hold funds.

## Features

- **Private Key:** WIF encoding (compressed and uncompressed) with every intermediate step, WIF decoding with checksum verification, and WIF validation.
- **Public Key:** Derive compressed or uncompressed public keys from a WIF, and validate public keys, including the on-curve check.
- **Address:** Derive P2PKH, P2SH-P2WPKH, P2WPKH, and P2TR (BIP-86) addresses from a private key, public key, or public key hash. Decode and validate mainnet and testnet Base58Check, bech32, and bech32m addresses.
- **Mini Key:** Generate and validate Casascius mini keys and derive their private keys, WIFs, and addresses.
- **Seed Phrase:** Generate and validate BIP-39 phrases with an optional phrase extension. Derive the BIP-32 root key, BIP-44/49/84 account keys (xprv/yprv/zprv), and receive addresses for any account path.

The Private Key, Public Key, and Address pages share the current key. Fields derived from another field update whenever that field changes.

## Development

Requires Node 22.22.2 or later (`.nvmrc` pins 26, so `nvm use` selects it) and pnpm.

```sh
pnpm install
pnpm dev        # Vite dev server
pnpm test       # Vitest
pnpm typecheck  # tsc
pnpm lint       # ESLint
pnpm build      # type-check and production build
```

Cryptographic primitives come from the audited [noble](https://paulmillr.com/noble/) and [scure](https://github.com/paulmillr/scure-base) libraries. The Bitcoin-specific encodings are implemented in `src/lib` and tested against the published BIP test vectors.
