// @vitest-environment node
import { describe, expect, it } from 'vitest'
import { bytesToHex, concatBytes, doubleSha256, hash160, hexToBytes, isHex, ripemd160, sha256, taggedHash, utf8ToBytes } from './hash'

const hex = (bytes: Uint8Array) => bytesToHex(bytes)

describe('sha256 (FIPS 180-4 examples)', () => {
  it('hashes the empty string', () => {
    expect(hex(sha256(new Uint8Array()))).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855')
  })

  it('hashes "abc"', () => {
    expect(hex(sha256(utf8ToBytes('abc')))).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
  })
})

describe('doubleSha256', () => {
  it('equals sha256 applied twice', () => {
    const data = utf8ToBytes('hello')
    expect(hex(doubleSha256(data))).toBe(hex(sha256(sha256(data))))
  })

  it('hashes the empty string', () => {
    expect(hex(doubleSha256(new Uint8Array()))).toBe('5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456')
  })
})

describe('ripemd160 (RIPEMD-160 reference examples)', () => {
  it.each([
    ['', '9c1185a5c5e9fc54612808977ee8f548b2258d31'],
    ['a', '0bdc9d2d256b3ee9daae347be6f4dc835a467ffe'],
    ['abc', '8eb208f7e05d987a9b044a8e98c6b087f15a0bfc'],
    ['message digest', '5d0689ef49d2fae572b881b123a85ffa21595f36'],
  ])('hashes %j', (input, expected) => {
    expect(hex(ripemd160(utf8ToBytes(input)))).toBe(expected)
  })
})

describe('hash160', () => {
  it('hashes the generator point (BIP-173 example program)', () => {
    const pubkey = hexToBytes('0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798')
    expect(hex(hash160(pubkey))).toBe('751e76e8199196d454941c45d1b3a323f1433bd6')
  })
})

describe('taggedHash', () => {
  it('matches the BIP-340 definition', () => {
    const tagHash = sha256(utf8ToBytes('TapTweak'))
    const message = hexToBytes('cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115')
    expect(hex(taggedHash('TapTweak', message))).toBe(hex(sha256(concatBytes(tagHash, tagHash, message))))
  })
})

describe('hex helpers', () => {
  it('accepts upper- and lowercase hex', () => {
    expect(hex(hexToBytes('ABcd'))).toBe('abcd')
  })

  it('isHex checks characters, parity, and byte length', () => {
    expect(isHex('00ff')).toBe(true)
    expect(isHex('00ff', 2)).toBe(true)
    expect(isHex('00ff', 3)).toBe(false)
    expect(isHex('0ff')).toBe(false)
    expect(isHex('zz')).toBe(false)
    expect(isHex('')).toBe(false)
  })
})
