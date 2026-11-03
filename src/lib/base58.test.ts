// @vitest-environment node
import { describe, expect, it } from 'vitest'
import { BASE58_ALPHABET, decodeBase58, decodeBase58Check, encodeBase58, encodeBase58Check, isBase58 } from './base58'
import { bytesToHex, hexToBytes } from './hash'

describe('Base58', () => {
  it('uses the Bitcoin alphabet', () => {
    expect(BASE58_ALPHABET).toBe('123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz')
  })

  it('encodes leading zero bytes as 1s', () => {
    expect(encodeBase58(new Uint8Array([0, 0, 1]))).toBe('112')
  })

  it('round-trips arbitrary bytes', () => {
    const bytes = hexToBytes('00010966776006953d5567439e5e39f86a0d273beed61967f6')
    expect(bytesToHex(decodeBase58(encodeBase58(bytes)))).toBe(bytesToHex(bytes))
  })

  it('decodes a known P2PKH address to version, hash, and checksum', () => {
    expect(bytesToHex(decodeBase58('16UwLL9Risc3QfPqBUvKofHmBQ7wMtjvM'))).toBe(
      '00010966776006953d5567439e5e39f86a0d273beed61967f6',
    )
  })

  it('detects non-Base58 characters', () => {
    expect(isBase58('16UwLL9Risc3QfPqBUvKofHmBQ7wMtjvM')).toBe(true)
    for (const bad of ['0', 'O', 'I', 'l', '+', '']) expect(isBase58(bad)).toBe(false)
  })
})

describe('Base58Check', () => {
  const payload = hexToBytes('00010966776006953d5567439e5e39f86a0d273bee')

  it('appends the double-SHA256 checksum', () => {
    expect(encodeBase58Check(payload)).toBe('16UwLL9Risc3QfPqBUvKofHmBQ7wMtjvM')
  })

  it('verifies and strips the checksum', () => {
    expect(bytesToHex(decodeBase58Check('16UwLL9Risc3QfPqBUvKofHmBQ7wMtjvM'))).toBe(bytesToHex(payload))
  })

  it('rejects a bad checksum', () => {
    expect(() => decodeBase58Check('16UwLL9Risc3QfPqBUvKofHmBQ7wMtjvN')).toThrow()
  })
})
