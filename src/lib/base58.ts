// Base58 and Base58Check encoding
import { base58, createBase58check } from '@scure/base'
import { sha256 } from '@noble/hashes/sha2.js'

export const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'

const base58check = createBase58check(sha256)

export function isBase58(value: string): boolean {
  return /^[1-9A-HJ-NP-Za-km-z]+$/.test(value)
}

export function encodeBase58(bytes: Uint8Array): string {
  return base58.encode(bytes)
}

export function decodeBase58(value: string): Uint8Array {
  return base58.decode(value)
}

export function encodeBase58Check(payload: Uint8Array): string {
  return base58check.encode(payload)
}

// Returns the payload; throws if the checksum is wrong
export function decodeBase58Check(value: string): Uint8Array {
  return base58check.decode(value)
}
