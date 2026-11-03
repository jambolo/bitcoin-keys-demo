// BIP-32 hierarchical deterministic keys with BIP-44/49/84/86 conventions
import { HARDENED_OFFSET, HDKey } from '@scure/bip32'
import { bytesToHex, hash160, hexToBytes } from './hash'
import { encodeWif } from './keys'
import {
  ADDRESS_TYPE_LABELS,
  p2pkhAddress,
  p2shP2wpkhAddress,
  p2trAddress,
  p2wpkhAddress,
  type AddressType,
} from './address'

export type ExtendedKeyPrefix = 'xprv' | 'yprv' | 'zprv'
export type ExtendedPublicKeyPrefix = 'xpub' | 'ypub' | 'zpub'

const PUBLIC_PREFIXES: Record<ExtendedKeyPrefix, ExtendedPublicKeyPrefix> = { xprv: 'xpub', yprv: 'ypub', zprv: 'zpub' }

// SLIP-132 version bytes
export const EXTENDED_KEY_VERSIONS: Record<ExtendedKeyPrefix, { private: number; public: number }> = {
  xprv: { private: 0x0488ade4, public: 0x0488b21e },
  yprv: { private: 0x049d7878, public: 0x049d7cb2 },
  zprv: { private: 0x04b2430c, public: 0x04b24746 },
}

export const PURPOSE_ADDRESS_TYPES: Record<number, AddressType> = {
  44: 'p2pkh',
  49: 'p2sh-p2wpkh',
  84: 'p2wpkh',
  86: 'p2tr',
}

export const STANDARD_ACCOUNT_PATHS: { path: string; purpose: number; description: string }[] = [
  { path: "m/44'/0'/0'", purpose: 44, description: 'Legacy (P2PKH)' },
  { path: "m/49'/0'/0'", purpose: 49, description: 'Nested SegWit (P2SH-P2WPKH)' },
  { path: "m/84'/0'/0'", purpose: 84, description: 'Native SegWit (P2WPKH)' },
  { path: "m/86'/0'/0'", purpose: 86, description: 'Taproot (P2TR)' },
]

export interface ParsedPath {
  valid: boolean
  error?: string
  path?: string
  indices?: number[]
}

// Accepts m/44'/0'/0' or m/44h/0h/0h; normalizes to apostrophes
export function parsePath(path: string): ParsedPath {
  const trimmed = path.trim()
  if (trimmed === '') return { valid: false, error: 'Empty path' }
  const segments = trimmed.split('/')
  if (segments[0] !== 'm') return { valid: false, error: "Path must start with 'm'" }

  const indices: number[] = []
  for (const segment of segments.slice(1)) {
    const match = /^(\d+)(['hH]?)$/.exec(segment)
    if (!match) return { valid: false, error: `Invalid path segment "${segment}"` }
    const index = Number(match[1])
    if (index >= HARDENED_OFFSET) return { valid: false, error: `Index ${index} is too large (must be below 2^31)` }
    indices.push(match[2] ? index + HARDENED_OFFSET : index)
  }
  return { valid: true, path: formatPath(indices), indices }
}

export function formatPath(indices: number[]): string {
  return ['m', ...indices.map((i) => (i >= HARDENED_OFFSET ? `${i - HARDENED_OFFSET}'` : `${i}`))].join('/')
}

// Purpose from the first hardened index, if any
export function purposeOf(indices: number[]): number | undefined {
  const first = indices[0]
  return first !== undefined && first >= HARDENED_OFFSET ? first - HARDENED_OFFSET : undefined
}

export function addressTypeForPurpose(purpose: number | undefined): AddressType {
  return (purpose !== undefined && PURPOSE_ADDRESS_TYPES[purpose]) || 'p2pkh'
}

export function prefixForPurpose(purpose: number | undefined): ExtendedKeyPrefix {
  if (purpose === 49) return 'yprv'
  if (purpose === 84) return 'zprv'
  return 'xprv'
}

export interface ExtendedKeyPair {
  path: string
  prefix: ExtendedKeyPrefix
  publicPrefix: ExtendedPublicKeyPrefix
  privateKey: string
  publicKey: string
}

function keyPair(seed: Uint8Array, path: string, prefix: ExtendedKeyPrefix): ExtendedKeyPair {
  const node = HDKey.fromMasterSeed(seed, EXTENDED_KEY_VERSIONS[prefix]).derive(path)
  return { path, prefix, publicPrefix: PUBLIC_PREFIXES[prefix], privateKey: node.privateExtendedKey, publicKey: node.publicExtendedKey }
}

export function rootKey(seed: Uint8Array): ExtendedKeyPair {
  return keyPair(seed, 'm', 'xprv')
}

// Extended keys at a path, serialized with the SLIP-132 prefix for its purpose
export function accountKeys(seed: Uint8Array, path: string): ExtendedKeyPair {
  const parsed = parsePath(path)
  if (!parsed.valid) throw new Error(parsed.error)
  return keyPair(seed, parsed.path!, prefixForPurpose(purposeOf(parsed.indices!)))
}

export function addressForType(type: AddressType, publicKeyHex: string): string {
  const hash = hash160(hexToBytes(publicKeyHex))
  switch (type) {
    case 'p2pkh':
      return p2pkhAddress(hash)
    case 'p2sh-p2wpkh':
      return p2shP2wpkhAddress(hash)
    case 'p2wpkh':
      return p2wpkhAddress(hash)
    case 'p2tr':
      return p2trAddress(publicKeyHex)
  }
}

export interface DerivedChildKey {
  path: string
  privateKeyHex: string
  privateKeyWif: string
  publicKey: string
  addressType: AddressType
  addressLabel: string
  address: string
}

// Receive (external chain 0) keys below an account path
export function deriveReceiveAddresses(seed: Uint8Array, accountPath: string, count: number): DerivedChildKey[] {
  const parsed = parsePath(accountPath)
  if (!parsed.valid) throw new Error(parsed.error)
  const addressType = addressTypeForPurpose(purposeOf(parsed.indices!))
  const receiveChain = HDKey.fromMasterSeed(seed).derive(parsed.path!).deriveChild(0)

  return Array.from({ length: count }, (_, i) => {
    const child = receiveChain.deriveChild(i)
    const privateKeyHex = bytesToHex(child.privateKey!)
    const publicKey = bytesToHex(child.publicKey!)
    return {
      path: `${parsed.path}/0/${i}`,
      privateKeyHex,
      privateKeyWif: encodeWif(privateKeyHex, true),
      publicKey,
      addressType,
      addressLabel: ADDRESS_TYPE_LABELS[addressType],
      address: addressForType(addressType, publicKey),
    }
  })
}
