// @vitest-environment node
import { describe, expect, it } from 'vitest'
import {
  compressPublicKey,
  CURVE_ORDER,
  decodeWif,
  derivePublicKey,
  describePublicKey,
  encodeWif,
  generateRandomPrivateKey,
  validatePrivateKeyHex,
  validatePublicKey,
  validateWif,
  wifSteps,
} from './keys'
import { encodeBase58Check } from './base58'
import { concatBytes, hexToBytes } from './hash'

// Bitcoin wiki "Wallet import format" example
const WIKI_KEY = '0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d'
const WIKI_WIF = '5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ'

// BIP-84 first receiving key
const BIP84_WIF = 'KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d'
const BIP84_PUBKEY = '0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c'

const KEY_ONE = '0000000000000000000000000000000000000000000000000000000000000001'
const G_COMPRESSED = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'
const G_UNCOMPRESSED =
  '0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8'

const N_HEX = CURVE_ORDER.toString(16)
const N_MINUS_ONE_HEX = (CURVE_ORDER - 1n).toString(16)

describe('validatePrivateKeyHex', () => {
  it('accepts keys from 1 to n − 1', () => {
    expect(validatePrivateKeyHex(KEY_ONE).valid).toBe(true)
    expect(validatePrivateKeyHex(N_MINUS_ONE_HEX).valid).toBe(true)
    expect(validatePrivateKeyHex(WIKI_KEY.toUpperCase()).valid).toBe(true)
  })

  it('rejects zero and n', () => {
    expect(validatePrivateKeyHex('0'.repeat(64))).toEqual({ valid: false, error: expect.stringContaining('Out of range') })
    expect(validatePrivateKeyHex(N_HEX)).toEqual({ valid: false, error: expect.stringContaining('Out of range') })
  })

  it('rejects bad characters and lengths', () => {
    expect(validatePrivateKeyHex('xyz').error).toMatch(/hexadecimal/)
    expect(validatePrivateKeyHex('abcd').error).toMatch(/got 4/)
    expect(validatePrivateKeyHex('').valid).toBe(false)
  })
})

describe('generateRandomPrivateKey', () => {
  it('produces distinct in-range keys', () => {
    const keys = new Set(Array.from({ length: 20 }, generateRandomPrivateKey))
    expect(keys.size).toBe(20)
    for (const key of keys) expect(validatePrivateKeyHex(key).valid).toBe(true)
  })
})

describe('wifSteps', () => {
  it('reproduces every step of the wiki example', () => {
    expect(wifSteps(WIKI_KEY, false)).toEqual({
      version: '80',
      privateKey: WIKI_KEY,
      compressionFlag: '',
      extendedKey: '80' + WIKI_KEY,
      firstSha256: '8147786c4d15106333bf278d71dadaf1079ef2d2440a4dde37d747ded5403592',
      secondSha256: '507a5b8dfed0fc6fe8801743720cedec06aa5c6fca72b07c49964492fb98a714',
      checksum: '507a5b8d',
      extendedKeyWithChecksum: '80' + WIKI_KEY + '507a5b8d',
      wif: WIKI_WIF,
    })
  })

  it('adds the 0x01 compression flag', () => {
    const steps = wifSteps(KEY_ONE, true)
    expect(steps.compressionFlag).toBe('01')
    expect(steps.extendedKey).toBe('80' + KEY_ONE + '01')
  })

  it('throws for an invalid key', () => {
    expect(() => wifSteps('0'.repeat(64), true)).toThrow(/Out of range/)
  })
})

describe('encodeWif', () => {
  it('encodes key 1 in both formats', () => {
    expect(encodeWif(KEY_ONE, true)).toBe('KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn')
    expect(encodeWif(KEY_ONE, false)).toBe('5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf')
  })

  it('normalizes uppercase hex', () => {
    expect(encodeWif(WIKI_KEY.toUpperCase(), false)).toBe(WIKI_WIF)
  })
})

describe('decodeWif', () => {
  it('decodes an uncompressed WIF', () => {
    expect(decodeWif(WIKI_WIF)).toEqual({
      valid: true,
      version: '80',
      privateKeyHex: WIKI_KEY,
      compressed: false,
      compressionFlag: '',
      checksum: '507a5b8d',
      expectedChecksum: '507a5b8d',
      checksumValid: true,
    })
  })

  it('decodes a compressed WIF', () => {
    const decoded = decodeWif(BIP84_WIF)
    expect(decoded.valid).toBe(true)
    expect(decoded.compressed).toBe(true)
    expect(decoded.compressionFlag).toBe('01')
    expect(encodeWif(decoded.privateKeyHex!, true)).toBe(BIP84_WIF)
  })

  it('reports a checksum mismatch with the parsed parts', () => {
    const decoded = decodeWif(WIKI_WIF.slice(0, -1) + 'K')
    expect(decoded.valid).toBe(false)
    expect(decoded.error).toMatch(/Checksum mismatch/)
    expect(decoded.privateKeyHex).toBeDefined()
  })

  it('rejects non-Base58 characters, bad lengths, and empty input', () => {
    expect(decodeWif('0OIl').error).toMatch(/Base58/)
    expect(decodeWif('5HueCGU8').error).toMatch(/Invalid length/)
    expect(decodeWif('').error).toBe('Empty input')
  })

  it('rejects testnet and unknown version bytes', () => {
    // BIP-49 testnet example key
    expect(decodeWif('cULrpoZGXiuC19Uhvykx7NugygA3k86b3hmdCeyvHYQZSxojGyXJ').error).toMatch(/Testnet/)
    const other = encodeBase58Check(concatBytes(new Uint8Array([0x81]), hexToBytes(KEY_ONE)))
    expect(decodeWif(other).error).toMatch(/Unknown version byte 0x81/)
  })

  it('rejects a bad compression flag', () => {
    const bad = encodeBase58Check(concatBytes(new Uint8Array([0x80]), hexToBytes(KEY_ONE), new Uint8Array([0x02])))
    expect(decodeWif(bad).error).toMatch(/compression flag 0x02/)
  })

  it('rejects out-of-range keys', () => {
    const zero = encodeBase58Check(concatBytes(new Uint8Array([0x80]), new Uint8Array(32), new Uint8Array([0x01])))
    expect(decodeWif(zero).error).toMatch(/Out of range/)
  })
})

describe('validateWif', () => {
  it('returns only validity and error', () => {
    expect(validateWif(WIKI_WIF)).toEqual({ valid: true })
    expect(validateWif('abc')).toEqual({ valid: false, error: expect.any(String) })
  })
})

describe('derivePublicKey', () => {
  it('derives G from key 1', () => {
    expect(derivePublicKey(KEY_ONE, true)).toBe(G_COMPRESSED)
    expect(derivePublicKey(KEY_ONE, false)).toBe(G_UNCOMPRESSED)
  })

  it('matches the BIP-84 example', () => {
    expect(derivePublicKey(decodeWif(BIP84_WIF).privateKeyHex!, true)).toBe(BIP84_PUBKEY)
  })

  it('throws for an invalid key', () => {
    expect(() => derivePublicKey('00', true)).toThrow()
  })
})

describe('validatePublicKey', () => {
  it('accepts valid compressed and uncompressed keys', () => {
    expect(validatePublicKey(G_COMPRESSED)).toEqual({ valid: true })
    expect(validatePublicKey(G_UNCOMPRESSED)).toEqual({ valid: true })
    expect(validatePublicKey(BIP84_PUBKEY.toUpperCase())).toEqual({ valid: true })
  })

  it('rejects bad prefixes, characters, and lengths', () => {
    expect(validatePublicKey('05' + 'ab'.repeat(32)).error).toMatch(/Invalid prefix 05/)
    expect(validatePublicKey('').error).toMatch(/Invalid prefix \(none\)/)
    expect(validatePublicKey('02zz').error).toMatch(/hexadecimal/)
    expect(validatePublicKey(G_COMPRESSED.slice(0, -2)).error).toMatch(/66 hex characters/)
    expect(validatePublicKey(G_UNCOMPRESSED + '00').error).toMatch(/130 hex characters/)
  })

  it('rejects points that are not on the curve', () => {
    expect(validatePublicKey('02' + 'ff'.repeat(32)).error).toMatch(/not a point|Not a point/)
    const wrongY = G_UNCOMPRESSED.slice(0, -1) + '9'
    expect(validatePublicKey(wrongY).error).toBe('Not a point on the secp256k1 curve')
  })
})

describe('describePublicKey', () => {
  it('describes a compressed key', () => {
    expect(describePublicKey(G_COMPRESSED)).toEqual({
      compressed: true,
      byteLength: 33,
      hexLength: 66,
      prefix: '02',
      prefixMeaning: 'Compressed, even y-coordinate',
      x: G_COMPRESSED.slice(2),
      y: G_UNCOMPRESSED.slice(66),
      yParity: 'even',
    })
  })

  it('describes an uncompressed key', () => {
    const description = describePublicKey(G_UNCOMPRESSED)
    expect(description.compressed).toBe(false)
    expect(description.byteLength).toBe(65)
    expect(description.prefixMeaning).toMatch(/Uncompressed/)
  })

  it('reports odd parity for an 03 key', () => {
    expect(describePublicKey(BIP84_PUBKEY).yParity).toBe('odd')
  })

  it('throws for an invalid key', () => {
    expect(() => describePublicKey('02')).toThrow()
  })
})

describe('compressPublicKey', () => {
  it('compresses an uncompressed key', () => {
    expect(compressPublicKey(G_UNCOMPRESSED)).toBe(G_COMPRESSED)
  })
})
