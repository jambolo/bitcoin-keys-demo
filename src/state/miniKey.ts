// Mini Key page: view model
import { addressesFromPublicKey } from '@/lib/address'
import { derivePublicKey, encodeWif } from '@/lib/keys'
import { miniKeyToPrivateKey, validateMiniKey, type MiniKeyValidation } from '@/lib/mini-key'

export interface MiniKeyAddress {
  label: string
  address: string
}

export interface MiniKeyDerivation {
  privateKeyHex: string
  compressedWif: string
  uncompressedWif: string
  uncompressedPublicKey: string
  compressedPublicKey: string
  addresses: MiniKeyAddress[]
}

export interface MiniKeyView {
  validation?: MiniKeyValidation
  derivation?: MiniKeyDerivation
}

function p2pkh(publicKey: string): string {
  return addressesFromPublicKey(publicKey).find((a) => a.type === 'p2pkh')!.address!
}

export function miniKeyView(miniKey: string): MiniKeyView {
  if (!miniKey) return {}
  const validation = validateMiniKey(miniKey)
  if (!validation.valid) return { validation }

  const privateKeyHex = miniKeyToPrivateKey(miniKey)
  const uncompressedPublicKey = derivePublicKey(privateKeyHex, false)
  const compressedPublicKey = derivePublicKey(privateKeyHex, true)
  return {
    validation,
    derivation: {
      privateKeyHex,
      compressedWif: encodeWif(privateKeyHex, true),
      uncompressedWif: encodeWif(privateKeyHex, false),
      uncompressedPublicKey,
      compressedPublicKey,
      addresses: [
        { label: 'P2PKH, uncompressed key (the address used with mini keys)', address: p2pkh(uncompressedPublicKey) },
        { label: 'P2PKH, compressed key', address: p2pkh(compressedPublicKey) },
      ],
    },
  }
}
