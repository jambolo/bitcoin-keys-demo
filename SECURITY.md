# Security Policy

## Scope

Bitcoin Keys Demo is an educational tool. Every key, seed phrase, and address it generates or displays should be treated as compromised. Never use them to hold funds, and never enter keys or seed phrases that control real funds.

All computation runs in the browser. The app makes no network requests; inputs are stored only in the browser's `localStorage`.

## Reporting a Vulnerability

Please report vulnerabilities privately through GitHub's [private vulnerability reporting](https://github.com/jambolo/bitcoin-keys-demo/security/advisories/new) rather than in a public issue.

Include:

- A description of the issue and its impact
- Steps to reproduce, or a proof of concept
- The affected files or components, if known

Incorrect cryptographic output (a key, address, or encoding that does not match the relevant BIP or standard) is also welcome as a security report or as an ordinary issue.
