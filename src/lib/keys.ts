// Private keys, WIF encoding, and public keys
import { secp256k1 } from '@noble/curves/secp256k1.js'
import { bytesToHex, hexToBytes, sha256 } from './hash'
import { decodeBase58, encodeBase58, isBase58 } from './base58'

export interface Validation {
  valid: boolean
  error?: string
}

// secp256k1 group order n
export const CURVE_ORDER = secp256k1.Point.Fn.ORDER

export const WIF_VERSION = 0x80
export const TESTNET_WIF_VERSION = 0xef
export const COMPRESSION_FLAG = 0x01

const HEX_CHARS = /^[0-9a-fA-F]*$/

function byteHex(byte: number): string {
  return byte.toString(16).padStart(2, '0')
}

// Private keys

export function validatePrivateKeyHex(hex: string): Validation {
  if (!HEX_CHARS.test(hex)) return { valid: false, error: 'Only hexadecimal characters (0-9, a-f) are allowed' }
  if (hex.length !== 64) return { valid: false, error: `Must be 64 hex characters (32 bytes); got ${hex.length}` }
  const k = BigInt('0x' + hex)
  if (k === 0n || k >= CURVE_ORDER) {
    return { valid: false, error: 'Out of range: must be between 1 and n − 1 (the secp256k1 group order)' }
  }
  return { valid: true }
}

function assertPrivateKeyHex(hex: string): void {
  const result = validatePrivateKeyHex(hex)
  if (!result.valid) throw new Error(result.error)
}

export function generateRandomPrivateKey(): string {
  return bytesToHex(secp256k1.utils.randomSecretKey())
}

// WIF

export interface WifSteps {
  version: string
  privateKey: string
  compressionFlag: string
  extendedKey: string
  firstSha256: string
  secondSha256: string
  checksum: string
  extendedKeyWithChecksum: string
  wif: string
}

// Every intermediate value of WIF encoding
export function wifSteps(privateKeyHex: string, compressed: boolean): WifSteps {
  assertPrivateKeyHex(privateKeyHex)
  const privateKey = privateKeyHex.toLowerCase()
  const version = byteHex(WIF_VERSION)
  const compressionFlag = compressed ? byteHex(COMPRESSION_FLAG) : ''
  const extendedKey = version + privateKey + compressionFlag
  const first = sha256(hexToBytes(extendedKey))
  const second = sha256(first)
  const checksum = bytesToHex(second.slice(0, 4))
  const extendedKeyWithChecksum = extendedKey + checksum
  return {
    version,
    privateKey,
    compressionFlag,
    extendedKey,
    firstSha256: bytesToHex(first),
    secondSha256: bytesToHex(second),
    checksum,
    extendedKeyWithChecksum,
    wif: encodeBase58(hexToBytes(extendedKeyWithChecksum)),
  }
}

export function encodeWif(privateKeyHex: string, compressed: boolean): string {
  return wifSteps(privateKeyHex, compressed).wif
}

export interface WifDecoding extends Validation {
  version?: string
  privateKeyHex?: string
  compressed?: boolean
  compressionFlag?: string
  checksum?: string
  expectedChecksum?: string
  checksumValid?: boolean
}

// Decodes a WIF, reporting every component that could be parsed even when invalid
export function decodeWif(wif: string): WifDecoding {
  if (wif.length === 0) return { valid: false, error: 'Empty input' }
  if (!isBase58(wif)) return { valid: false, error: 'Contains characters outside the Base58 alphabet' }

  const bytes = decodeBase58(wif)
  if (bytes.length !== 37 && bytes.length !== 38) {
    return {
      valid: false,
      error: `Invalid length: decodes to ${bytes.length} bytes (expected 37 for uncompressed or 38 for compressed)`,
    }
  }

  const payload = bytes.slice(0, -4)
  const compressed = bytes.length === 38
  const checksum = bytesToHex(bytes.slice(-4))
  const expectedChecksum = bytesToHex(sha256(sha256(payload)).slice(0, 4))
  const parts = {
    version: byteHex(payload[0]),
    privateKeyHex: bytesToHex(payload.slice(1, 33)),
    compressed,
    compressionFlag: compressed ? byteHex(payload[33]) : '',
    checksum,
    expectedChecksum,
    checksumValid: checksum === expectedChecksum,
  }

  if (!parts.checksumValid) {
    return { ...parts, valid: false, error: `Checksum mismatch: expected ${parts.expectedChecksum}` }
  }
  if (payload[0] !== WIF_VERSION) {
    const error = payload[0] === TESTNET_WIF_VERSION
      ? 'Testnet WIF (version 0xef); only mainnet keys (0x80) are supported'
      : `Unknown version byte 0x${parts.version}; mainnet WIF uses 0x80`
    return { ...parts, valid: false, error }
  }
  if (compressed && payload[33] !== COMPRESSION_FLAG) {
    return { ...parts, valid: false, error: `Invalid compression flag 0x${parts.compressionFlag}; expected 0x01` }
  }
  const range = validatePrivateKeyHex(parts.privateKeyHex)
  if (!range.valid) return { ...parts, valid: false, error: range.error }

  return { ...parts, valid: true }
}

export function validateWif(wif: string): Validation {
  const { valid, error } = decodeWif(wif)
  return valid ? { valid } : { valid, error }
}

// Public keys

export function derivePublicKey(privateKeyHex: string, compressed: boolean): string {
  assertPrivateKeyHex(privateKeyHex)
  return bytesToHex(secp256k1.getPublicKey(hexToBytes(privateKeyHex), compressed))
}

export function validatePublicKey(hex: string): Validation {
  if (!HEX_CHARS.test(hex)) return { valid: false, error: 'Only hexadecimal characters (0-9, a-f) are allowed' }

  const prefix = hex.slice(0, 2)
  let expectedLength: number
  let format: string
  if (prefix === '02' || prefix === '03') {
    expectedLength = 66
    format = 'Compressed'
  } else if (prefix === '04') {
    expectedLength = 130
    format = 'Uncompressed'
  } else {
    return {
      valid: false,
      error: `Invalid prefix ${prefix || '(none)'}: expected 02 or 03 (compressed) or 04 (uncompressed)`,
    }
  }
  if (hex.length !== expectedLength) {
    return {
      valid: false,
      error: `${format} public keys are ${expectedLength} hex characters (${expectedLength / 2} bytes); got ${hex.length}`,
    }
  }

  try {
    secp256k1.Point.fromHex(hex.toLowerCase()).assertValidity()
  } catch {
    return { valid: false, error: 'Not a point on the secp256k1 curve' }
  }
  return { valid: true }
}

export interface PublicKeyDescription {
  compressed: boolean
  byteLength: number
  hexLength: number
  prefix: string
  prefixMeaning: string
  x: string
  y: string
  yParity: 'even' | 'odd'
}

// Describes a valid public key; throws if it is invalid
export function describePublicKey(hex: string): PublicKeyDescription {
  const validation = validatePublicKey(hex)
  if (!validation.valid) throw new Error(validation.error)

  const { x, y } = secp256k1.Point.fromHex(hex.toLowerCase()).toAffine()
  const compressed = hex.length === 66
  const prefix = hex.slice(0, 2)
  const yParity = y % 2n === 0n ? 'even' : 'odd'
  return {
    compressed,
    byteLength: hex.length / 2,
    hexLength: hex.length,
    prefix,
    prefixMeaning: compressed ? `Compressed, ${yParity} y-coordinate` : 'Uncompressed, x and y coordinates follow',
    x: x.toString(16).padStart(64, '0'),
    y: y.toString(16).padStart(64, '0'),
    yParity,
  }
}

// Converts a valid public key to its compressed form
export function compressPublicKey(hex: string): string {
  return secp256k1.Point.fromHex(hex.toLowerCase()).toHex(true)
}
