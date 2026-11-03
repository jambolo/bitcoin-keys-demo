// Hash functions and byte/hex helpers
import { sha256 as nobleSha256 } from '@noble/hashes/sha2.js'
import { ripemd160 as nobleRipemd160 } from '@noble/hashes/legacy.js'
import { bytesToHex, concatBytes, hexToBytes as nobleHexToBytes, utf8ToBytes } from '@noble/hashes/utils.js'
import { schnorr } from '@noble/curves/secp256k1.js'

export { bytesToHex, concatBytes, utf8ToBytes }

export function hexToBytes(hex: string): Uint8Array {
  return nobleHexToBytes(hex.toLowerCase())
}

// True if the string is non-empty, even-length hex (optionally of an exact byte length)
export function isHex(value: string, byteLength?: number): boolean {
  if (!/^[0-9a-fA-F]+$/.test(value) || value.length % 2 !== 0) return false
  return byteLength === undefined || value.length === byteLength * 2
}

export function sha256(data: Uint8Array): Uint8Array {
  return nobleSha256(data)
}

export function doubleSha256(data: Uint8Array): Uint8Array {
  return nobleSha256(nobleSha256(data))
}

export function ripemd160(data: Uint8Array): Uint8Array {
  return nobleRipemd160(data)
}

// RIPEMD160(SHA256(data))
export function hash160(data: Uint8Array): Uint8Array {
  return nobleRipemd160(nobleSha256(data))
}

// BIP-340 tagged hash: SHA256(SHA256(tag) || SHA256(tag) || data)
export function taggedHash(tag: string, ...messages: Uint8Array[]): Uint8Array {
  return schnorr.utils.taggedHash(tag, ...messages)
}
