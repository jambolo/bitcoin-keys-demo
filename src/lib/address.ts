// Address generation, decoding, and validation
import { bytesToHex, concatBytes, doubleSha256, hash160, hexToBytes, isHex } from './hash'
import { decodeBase58, encodeBase58Check, isBase58 } from './base58'
import { decodeSegwitAddress, encodeSegwitAddress, type Network } from './segwit'
import { taprootOutputKey } from './taproot'
import { validatePublicKey } from './keys'

export type { Network }

export type AddressType = 'p2pkh' | 'p2sh-p2wpkh' | 'p2wpkh' | 'p2tr'

export const ADDRESS_TYPE_LABELS: Record<AddressType, string> = {
  p2pkh: 'P2PKH (Legacy)',
  'p2sh-p2wpkh': 'P2SH-P2WPKH (Nested SegWit)',
  p2wpkh: 'P2WPKH (Native SegWit)',
  p2tr: 'P2TR (Taproot)',
}

export const ADDRESS_TYPE_NAMES: Record<AddressType, string> = {
  p2pkh: 'P2PKH',
  'p2sh-p2wpkh': 'P2SH-P2WPKH',
  p2wpkh: 'P2WPKH',
  p2tr: 'P2TR',
}

export const ADDRESS_TYPES: AddressType[] = ['p2pkh', 'p2sh-p2wpkh', 'p2wpkh', 'p2tr']

const BASE58_VERSIONS: Record<Network, { p2pkh: number; p2sh: number }> = {
  mainnet: { p2pkh: 0x00, p2sh: 0x05 },
  testnet: { p2pkh: 0x6f, p2sh: 0xc4 },
}

// Builders

export function p2pkhAddress(publicKeyHash: Uint8Array, network: Network = 'mainnet'): string {
  return encodeBase58Check(concatBytes(new Uint8Array([BASE58_VERSIONS[network].p2pkh]), publicKeyHash))
}

// OP_0 <20-byte public key hash>
export function p2wpkhScript(publicKeyHash: Uint8Array): Uint8Array {
  return concatBytes(new Uint8Array([0x00, 0x14]), publicKeyHash)
}

export function p2shP2wpkhAddress(publicKeyHash: Uint8Array, network: Network = 'mainnet'): string {
  const scriptHash = hash160(p2wpkhScript(publicKeyHash))
  return encodeBase58Check(concatBytes(new Uint8Array([BASE58_VERSIONS[network].p2sh]), scriptHash))
}

export function p2wpkhAddress(publicKeyHash: Uint8Array, network: Network = 'mainnet'): string {
  return encodeSegwitAddress(network, 0, publicKeyHash)
}

export function p2trAddress(publicKeyHex: string, network: Network = 'mainnet'): string {
  return encodeSegwitAddress(network, 1, taprootOutputKey(publicKeyHex))
}

export function publicKeyHash(publicKeyHex: string): string {
  return bytesToHex(hash160(hexToBytes(publicKeyHex)))
}

// Address sets

export interface DerivedAddress {
  type: AddressType
  name: string
  label: string
  address?: string
  unavailable?: string
  note?: string
}

function entry(type: AddressType, fields: Partial<DerivedAddress>): DerivedAddress {
  return { type, name: ADDRESS_TYPE_NAMES[type], label: ADDRESS_TYPE_LABELS[type], ...fields }
}

// All four standard address types for a public key; throws if the key is invalid
export function addressesFromPublicKey(publicKeyHex: string, network: Network = 'mainnet'): DerivedAddress[] {
  const validation = validatePublicKey(publicKeyHex)
  if (!validation.valid) throw new Error(validation.error)

  const hash = hash160(hexToBytes(publicKeyHex))
  const compressed = publicKeyHex.length === 66
  const segwitUnavailable = 'SegWit requires a compressed public key'
  return [
    entry('p2pkh', { address: p2pkhAddress(hash, network) }),
    entry('p2sh-p2wpkh', compressed ? { address: p2shP2wpkhAddress(hash, network) } : { unavailable: segwitUnavailable }),
    entry('p2wpkh', compressed ? { address: p2wpkhAddress(hash, network) } : { unavailable: segwitUnavailable }),
    entry('p2tr', { address: p2trAddress(publicKeyHex, network) }),
  ]
}

// Address types computable from a public key hash alone; throws if the hash is invalid
export function addressesFromHash160(publicKeyHashHex: string, network: Network = 'mainnet'): DerivedAddress[] {
  const validation = validateHash160(publicKeyHashHex)
  if (!validation.valid) throw new Error(validation.error)

  const hash = hexToBytes(publicKeyHashHex)
  const segwitNote = 'Valid only if the hash is of a compressed public key'
  return [
    entry('p2pkh', { address: p2pkhAddress(hash, network) }),
    entry('p2sh-p2wpkh', { address: p2shP2wpkhAddress(hash, network), note: segwitNote }),
    entry('p2wpkh', { address: p2wpkhAddress(hash, network), note: segwitNote }),
    entry('p2tr', { unavailable: 'Requires the public key; Taproot commits to the key itself, not its hash' }),
  ]
}

export function validateHash160(hex: string): { valid: boolean; error?: string } {
  if (!/^[0-9a-fA-F]*$/.test(hex)) return { valid: false, error: 'Only hexadecimal characters (0-9, a-f) are allowed' }
  if (!isHex(hex, 20)) return { valid: false, error: `Must be 40 hex characters (20 bytes); got ${hex.length}` }
  return { valid: true }
}

// Decoding and validation

export type DecodedAddressType = AddressType | 'p2sh' | 'p2wsh' | 'witness-unknown'

export interface AddressDecoding {
  valid: boolean
  error?: string
  type?: DecodedAddressType
  typeLabel?: string
  network?: Network
  encoding?: 'base58check' | 'bech32' | 'bech32m'
  encodingLabel?: string
  version?: string
  witnessVersion?: number
  payload?: string
  payloadLabel?: string
  checksum?: string
}

function decodeBase58Address(address: string): AddressDecoding {
  if (!isBase58(address)) return { valid: false, error: 'Contains characters outside the Base58 alphabet' }
  const bytes = decodeBase58(address)
  if (bytes.length !== 25) return { valid: false, error: `Invalid length: decodes to ${bytes.length} bytes (expected 25)` }

  const versionByte = bytes[0]
  const parts: AddressDecoding = {
    valid: false,
    encoding: 'base58check',
    encodingLabel: `Base58Check, version byte 0x${bytesToHex(bytes.slice(0, 1))}`,
    version: bytesToHex(bytes.slice(0, 1)),
    payload: bytesToHex(bytes.slice(1, 21)),
    checksum: bytesToHex(bytes.slice(21)),
  }
  const expected = bytesToHex(doubleSha256(bytes.slice(0, 21)).slice(0, 4))
  if (parts.checksum !== expected) return { ...parts, error: `Checksum mismatch: expected ${expected}` }

  for (const network of Object.keys(BASE58_VERSIONS) as Network[]) {
    if (versionByte === BASE58_VERSIONS[network].p2pkh) {
      return { ...parts, valid: true, network, type: 'p2pkh', typeLabel: ADDRESS_TYPE_LABELS.p2pkh, payloadLabel: 'Public key hash' }
    }
    if (versionByte === BASE58_VERSIONS[network].p2sh) {
      return { ...parts, valid: true, network, type: 'p2sh', typeLabel: 'P2SH (Pay to Script Hash)', payloadLabel: 'Script hash' }
    }
  }
  return { ...parts, error: `Unknown version byte 0x${parts.version}` }
}

function decodeSegwit(address: string): AddressDecoding {
  try {
    const { network, version, program, encoding } = decodeSegwitAddress(address)
    const encodingLabel = `${encoding}, witness version ${version}`
    const parts = { valid: true, network, encoding, encodingLabel, witnessVersion: version, payload: bytesToHex(program) }
    if (version === 0 && program.length === 20) {
      return { ...parts, type: 'p2wpkh', typeLabel: ADDRESS_TYPE_LABELS.p2wpkh, payloadLabel: 'Public key hash' }
    }
    if (version === 0) {
      return { ...parts, type: 'p2wsh', typeLabel: 'P2WSH (Native SegWit script)', payloadLabel: 'Script hash' }
    }
    if (version === 1 && program.length === 32) {
      return { ...parts, type: 'p2tr', typeLabel: ADDRESS_TYPE_LABELS.p2tr, payloadLabel: 'Taproot output key' }
    }
    return { ...parts, type: 'witness-unknown', typeLabel: `Witness v${version} (not yet defined)`, payloadLabel: 'Witness program' }
  } catch (error) {
    return { valid: false, error: (error as Error).message }
  }
}

export function decodeAddress(address: string): AddressDecoding {
  if (address.length === 0) return { valid: false, error: 'Empty input' }
  const lower = address.toLowerCase()
  if (lower.startsWith('bc1') || lower.startsWith('tb1')) return decodeSegwit(address)
  return decodeBase58Address(address)
}

export function validateAddress(address: string): { valid: boolean; error?: string; typeLabel?: string; network?: Network } {
  const { valid, error, typeLabel, network } = decodeAddress(address)
  return valid ? { valid, typeLabel, network } : { valid, error }
}
