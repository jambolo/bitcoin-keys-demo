// localStorage keys written by earlier versions; some held private keys
export const LEGACY_STORAGE_KEYS = [
  'private-key-hex',
  'private-key-wif-input',
  'private-key-validation-input',
  'shared-compressed-wif',
  'shared-taproot-address',
  'public-key-wif-input',
  'public-key-validation-input',
  'address-wif-input',
  'address-hex-input',
  'address-pubkey-input',
  'address-hash-input',
  'address-decode-input',
  'address-validation-input',
  'mini-key-input',
  'seed-phrase',
  'seed-derivation-path',
  'seed-word-count',
]

export function removeLegacyStorage(): void {
  try {
    for (const key of LEGACY_STORAGE_KEYS) window.localStorage.removeItem(key)
  } catch {
    // Storage unavailable
  }
}
