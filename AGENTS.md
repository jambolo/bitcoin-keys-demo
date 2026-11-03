# AGENTS.md

Guidance for coding agents working in this repository.

## Project

Client-side educational demo of Bitcoin keys and addresses: private key ↔ WIF, public key derivation, address generation and decoding (P2PKH, P2SH-P2WPKH, P2WPKH, P2TR), mini keys, and BIP-39/BIP-32 seed phrases. No backend, no network calls.

`PRD.md` is the product spec. It requires every result to comply with Bitcoin standards, so correctness in `src/lib/` outranks UI polish.

## Commands

Tests need Node ≥ 22.22.2 (jsdom 30); `package.json` `engines` enforces it and `.nvmrc` pins 26. If `node -v` is older, run `nvm use`. Shell state doesn't persist between your commands, so prefix each command that needs it with `source ~/.nvm/nvm.sh && nvm use 26 >/dev/null &&`.

## Architecture

Three layers. The rule that matters most: **computation never lives in UI code.**

| Layer | Location | Contents | May import |
| --- | --- | --- | --- |
| Computation | `src/lib/` | Hashing, curve math, encoding, decoding, validation, derivation | noble/scure, other `src/lib` modules |
| Page logic | `src/state/` | Pure state transitions and view-model builders, one module per page | `src/lib` |
| UI | `src/hooks/`, `src/components/`, `src/App.tsx`, `src/main.tsx` | React glue and rendering | `src/lib`, `src/state` |

ESLint enforces the import boundaries, and every `src/lib` and `src/state` test runs in Vitest's `node` environment. A component should call a lib or state function and render the result. Don't compare, format, slice, or validate data in a component; add a field to the lib result or the view model instead.

### Derived fields and the shared key

Fields derived from another field must update when that field changes. The model:

- Each page's state is one persisted object (`usePersistentKV`, keys prefixed `v2:`).
- An editable derived field is a `DerivedField { value, source }` (`src/state/derived.ts`). `source` is the parent value it was derived from. A user edit keeps `source`, so the edit survives until the parent changes; a parent change re-derives the field.
- Editing a field to an invalid value clears everything downstream. Editing a field so it no longer matches its upstream fields clears those upstream fields locally.
- The Private Key, Public Key, and Address pages share one key, a WIF stored under `v2:current-key` (`useSharedKey`). `usePageState` runs the page's `sync` transition whenever the shared key changes, and publishes the page's `keySource` only from event handlers, never from effects. Keep it that way; writing the shared key from an effect causes the pages to overwrite each other.
- Mini Key and Seed Phrase are independent of the shared key. Seed derivation is async (PBKDF2); `SeedPage` keeps the previous result on screen, dimmed, until the new one arrives, so inputs don't unmount mid-typing.

## Conventions

- **Styling:** MUI components and `sx` only. There is no Tailwind. The theme (`src/theme.ts`) holds the PRD palette and fonts. Use `fontFamily: 'var(--font-mono)'` for hex values and addresses.
- **Fonts:** self-hosted via `@fontsource-variable/*`. Don't add remote assets.
- **Icons:** `@phosphor-icons/react`.
- **Pages are lazy-loaded** (`React.lazy` in `App.tsx`). Tests that render `App` must wait for the page to load; see `pageLoaded()` in `src/App.test.tsx`.
- **Shared components:** `CodeValue` (labeled monospace value with copy), `CopyButton`, `QRCodeDisplay` (renders SVG to an `<img>`).
- **Tests:**
  - Library tests use published vectors: BIP-32, BIP-49, BIP-84, BIP-86, BIP-173, BIP-350, the Trezor BIP-39 vectors (`src/test/vectors/`), and the Bitcoin wiki WIF and mini-key examples. Take expected values from those sources, never from the code's current output.
  - Component tests use React Testing Library with `renderWithTheme` and `setSharedKey` from `src/test/render.tsx`.
- **Style:** 2-space indentation, single quotes, no semicolons. There is no formatter; match the surrounding file.

## Dependencies

- pnpm 12 rejects releases less than a day old. Don't loosen that policy or add exemptions without asking.
- `pnpm-workspace.yaml` denies install scripts for `@swc/core` and `esbuild` (`allowBuilds: false`). Both work without them. Ask before approving any install script.
- TypeScript is pinned to `~6.0` because typescript-eslint supports only TypeScript below 6.1. Upgrade to TypeScript 7 only after typescript-eslint supports it.

## Security

- Treat any key this app generates or receives as compromised. Never put real keys or mnemonics in code, tests, fixtures, or logs; use published test vectors.
- Keep the app fully client-side. Don't add network requests, analytics, or remote assets.
- Use the noble/scure random sources (`randomSecretKey`, `randomBytes`, `generateMnemonic`). Never use `Math.random`.
- Don't log key material.
- `src/hooks/storage.ts` removes the localStorage keys left by earlier versions, which may hold old private keys.

## Verifying a change

1. `pnpm test`
2. `pnpm typecheck`
3. `pnpm lint`
4. `pnpm build`
5. For any change a user would see, run `pnpm dev` and check it in a browser.

Ask before adding or removing dependencies, changing package-manager settings, or restructuring `src/lib/` or `src/state/`.
