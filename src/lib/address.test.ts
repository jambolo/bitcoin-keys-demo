// @vitest-environment node
import { describe, expect, it } from 'vitest'
import {
  addressesFromHash160,
  addressesFromPublicKey,
  decodeAddress,
  p2pkhAddress,
  p2shP2wpkhAddress,
  p2trAddress,
  p2wpkhAddress,
  p2wpkhScript,
  publicKeyHash,
  validateAddress,
  validateHash160,
} from './address'
import { encodeBase58Check } from './base58'
import { bytesToHex, concatBytes, hexToBytes } from './hash'

const G_COMPRESSED = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'
const G_UNCOMPRESSED =
  '0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8'
const G_HASH = '751e76e8199196d454941c45d1b3a323f1433bd6'

describe('publicKeyHash', () => {
  it('is HASH160 of the key', () => {
    expect(publicKeyHash(G_COMPRESSED)).toBe(G_HASH)
  })
})

describe('address builders', () => {
  it('builds the P2PKH addresses of key 1', () => {
    expect(p2pkhAddress(hexToBytes(G_HASH))).toBe('1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH')
    expect(p2pkhAddress(hexToBytes(publicKeyHash(G_UNCOMPRESSED)))).toBe('1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm')
  })

  it('builds the BIP-173 P2WPKH example', () => {
    expect(p2wpkhAddress(hexToBytes(G_HASH))).toBe('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4')
  })

  it('builds the BIP-84 first receiving address', () => {
    const hash = hexToBytes(publicKeyHash('0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c'))
    expect(p2wpkhAddress(hash)).toBe('bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu')
  })

  it('builds the BIP-49 nested SegWit example', () => {
    const hash = hexToBytes(publicKeyHash('03a1af804ac108a8a51782198c2d034b28bf90c8803f5a53f76276fa69a4eae77f'))
    expect(bytesToHex(hash)).toBe('38971f73930f6c141d977ac4fd4a727c854935b3')
    expect(bytesToHex(p2wpkhScript(hash))).toBe('001438971f73930f6c141d977ac4fd4a727c854935b3')
    expect(p2shP2wpkhAddress(hash, 'testnet')).toBe('2Mww8dCYPUpKHofjgcXcBCEGmniw9CoaiD2')
  })

  it('builds the BIP-86 first receiving address from the internal key', () => {
    expect(p2trAddress('02cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115')).toBe(
      'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr',
    )
  })
})

describe('addressesFromPublicKey', () => {
  it('returns all four types for a compressed key', () => {
    const addresses = addressesFromPublicKey(G_COMPRESSED)
    expect(addresses.map((a) => a.type)).toEqual(['p2pkh', 'p2sh-p2wpkh', 'p2wpkh', 'p2tr'])
    expect(addresses[0].address).toBe('1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH')
    expect(addresses[1].address).toBe(p2shP2wpkhAddress(hexToBytes(G_HASH)))
    expect(addresses[1].address).toMatch(/^3/)
    expect(addresses[2].address).toBe('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4')
    expect(addresses[3].address).toMatch(/^bc1p/)
    expect(addresses.every((a) => a.label && !a.unavailable)).toBe(true)
  })

  it('marks SegWit types unavailable for an uncompressed key', () => {
    const addresses = addressesFromPublicKey(G_UNCOMPRESSED)
    expect(addresses[0].address).toBe('1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm')
    expect(addresses[1].unavailable).toMatch(/compressed/)
    expect(addresses[2].unavailable).toMatch(/compressed/)
    expect(addresses[3].address).toBe(addressesFromPublicKey(G_COMPRESSED)[3].address)
  })

  it('throws for an invalid key', () => {
    expect(() => addressesFromPublicKey('02abcd')).toThrow()
  })
})

describe('addressesFromHash160', () => {
  it('returns hash-based types and explains why Taproot is unavailable', () => {
    const addresses = addressesFromHash160(G_HASH)
    expect(addresses[0].address).toBe('1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH')
    expect(addresses[1].note).toMatch(/compressed/)
    expect(addresses[2].address).toBe('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4')
    expect(addresses[3].unavailable).toMatch(/public key/)
  })

  it('throws for an invalid hash', () => {
    expect(() => addressesFromHash160('1234')).toThrow(/40 hex characters/)
  })
})

describe('validateHash160', () => {
  it('requires 40 hex characters', () => {
    expect(validateHash160(G_HASH)).toEqual({ valid: true })
    expect(validateHash160('xx').error).toMatch(/hexadecimal/)
    expect(validateHash160('abcd').error).toMatch(/got 4/)
  })
})

describe('decodeAddress', () => {
  it('decodes P2PKH', () => {
    expect(decodeAddress('1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH')).toMatchObject({
      valid: true,
      type: 'p2pkh',
      network: 'mainnet',
      encoding: 'base58check',
      version: '00',
      payload: G_HASH,
      payloadLabel: 'Public key hash',
      checksum: expect.stringMatching(/^[0-9a-f]{8}$/),
    })
  })

  it('decodes P2SH', () => {
    const address = p2shP2wpkhAddress(hexToBytes(G_HASH))
    expect(decodeAddress(address)).toMatchObject({ valid: true, type: 'p2sh', version: '05', payloadLabel: 'Script hash' })
  })

  it('decodes testnet base58 addresses', () => {
    expect(decodeAddress(p2pkhAddress(hexToBytes(G_HASH), 'testnet'))).toMatchObject({ valid: true, type: 'p2pkh', network: 'testnet', version: '6f' })
    expect(decodeAddress('2Mww8dCYPUpKHofjgcXcBCEGmniw9CoaiD2')).toMatchObject({ valid: true, type: 'p2sh', network: 'testnet', version: 'c4' })
  })

  it('decodes native SegWit types', () => {
    expect(decodeAddress('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4')).toMatchObject({
      valid: true,
      type: 'p2wpkh',
      encoding: 'bech32',
      witnessVersion: 0,
      payload: G_HASH,
    })
    expect(decodeAddress('tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7')).toMatchObject({ valid: true, type: 'p2wsh', network: 'testnet' })
    expect(decodeAddress('bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr')).toMatchObject({
      valid: true,
      type: 'p2tr',
      encoding: 'bech32m',
      witnessVersion: 1,
      payload: 'a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c',
      payloadLabel: 'Taproot output key',
    })
    expect(decodeAddress('bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs')).toMatchObject({ valid: true, type: 'witness-unknown', witnessVersion: 2 })
  })

  it('reports errors', () => {
    expect(decodeAddress('').error).toBe('Empty input')
    expect(decodeAddress('1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMJ').error).toMatch(/Checksum mismatch/)
    expect(decodeAddress('1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAM0').error).toMatch(/Base58/)
    expect(decodeAddress('1BgGZ9tc').error).toMatch(/Invalid length/)
    expect(decodeAddress('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh').valid).toBe(false)
    expect(decodeAddress('tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq47Zagq').error).toBe('Mixed case')
  })

  it('rejects unknown base58 version bytes', () => {
    const otherCoin = encodeBase58Check(concatBytes(new Uint8Array([0x30]), hexToBytes(G_HASH)))
    expect(decodeAddress(otherCoin)).toMatchObject({ valid: false, error: 'Unknown version byte 0x30', payload: G_HASH })
  })
})

describe('validateAddress', () => {
  it('summarizes decodeAddress', () => {
    expect(validateAddress('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4')).toEqual({
      valid: true,
      typeLabel: 'P2WPKH (Native SegWit)',
      network: 'mainnet',
    })
    expect(validateAddress('not an address')).toEqual({ valid: false, error: expect.any(String) })
  })
})
