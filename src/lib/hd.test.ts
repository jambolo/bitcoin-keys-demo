// @vitest-environment node
import { describe, expect, it } from 'vitest'
import {
  accountKeys,
  addressTypeForPurpose,
  deriveReceiveAddresses,
  formatPath,
  parsePath,
  prefixForPurpose,
  purposeOf,
  rootKey,
} from './hd'
import { mnemonicToSeed } from './bip39'
import { hexToBytes } from './hash'
import bip32Vectors from '../test/vectors/bip32.json'

const ABANDON_ABOUT = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'
const H = 0x80000000

describe('BIP-32 test vectors', () => {
  bip32Vectors.forEach((vector, i) => {
    describe(`vector ${i + 1}`, () => {
      it.each(vector.chains.map((c) => [c.path, c]))('derives %s', (_, chain) => {
        const seed = hexToBytes(vector.seed)
        const keys = chain.path === 'm' ? rootKey(seed) : accountKeys(seed, chain.path)
        expect(keys.privateKey).toBe(chain.xprv)
        expect(keys.publicKey).toBe(chain.xpub)
      })
    })
  })
})

describe('BIP-84', async () => {
  const seed = await mnemonicToSeed(ABANDON_ABOUT)

  it('serializes the account keys with zprv/zpub', () => {
    expect(accountKeys(seed, "m/84'/0'/0'")).toEqual({
      path: "m/84'/0'/0'",
      prefix: 'zprv',
      publicPrefix: 'zpub',
      privateKey: 'zprvAdG4iTXWBoARxkkzNpNh8r6Qag3irQB8PzEMkAFeTRXxHpbF9z4QgEvBRmfvqWvGp42t42nvgGpNgYSJA9iefm1yYNZKEm7z6qUWCroSQnE',
      publicKey: 'zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs',
    })
  })

  it('derives the receiving addresses', () => {
    const [first, second] = deriveReceiveAddresses(seed, "m/84'/0'/0'", 2)
    expect(first).toMatchObject({
      path: "m/84'/0'/0'/0/0",
      privateKeyWif: 'KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d',
      publicKey: '0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c',
      addressType: 'p2wpkh',
      address: 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu',
    })
    expect(second).toMatchObject({
      privateKeyWif: 'Kxpf5b8p3qX56DKEe5NqWbNUP9MnqoRFzZwHRtsFqhzuvUJsYZCy',
      address: 'bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g',
    })
  })
})

describe('BIP-86', async () => {
  const seed = await mnemonicToSeed(ABANDON_ABOUT)

  it('derives the root and account keys', () => {
    expect(rootKey(seed).privateKey).toBe(
      'xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu',
    )
    expect(accountKeys(seed, "m/86'/0'/0'")).toMatchObject({
      prefix: 'xprv',
      privateKey: 'xprv9xgqHN7yz9MwCkxsBPN5qetuNdQSUttZNKw1dcYTV4mkaAFiBVGQziHs3NRSWMkCzvgjEe3n9xV8oYywvM8at9yRqyaZVz6TYYhX98VjsUk',
      publicKey: 'xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ',
    })
  })

  it('derives the Taproot receiving addresses', () => {
    const addresses = deriveReceiveAddresses(seed, "m/86h/0h/0h", 2).map((k) => k.address)
    expect(addresses).toEqual([
      'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr',
      'bc1p4qhjn9zdvkux4e44uhx8tc55attvtyu358kutcqkudyccelu0was9fqzwh',
    ])
  })
})

describe('BIP-44 and BIP-49 address types', async () => {
  const seed = await mnemonicToSeed(ABANDON_ABOUT)

  it('derives a P2PKH address for purpose 44', () => {
    const [first] = deriveReceiveAddresses(seed, "m/44'/0'/0'", 1)
    expect(first.addressType).toBe('p2pkh')
    expect(first.address).toBe('1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA')
  })

  it('derives a nested SegWit address and yprv keys for purpose 49', () => {
    const [first] = deriveReceiveAddresses(seed, "m/49'/0'/0'", 1)
    expect(first.addressType).toBe('p2sh-p2wpkh')
    expect(first.address).toMatch(/^3/)
    expect(accountKeys(seed, "m/49'/0'/0'").privateKey).toMatch(/^yprv/)
    expect(accountKeys(seed, "m/49'/0'/0'").publicKey).toMatch(/^ypub/)
  })

  it('returns the requested number of keys with sequential paths', () => {
    const keys = deriveReceiveAddresses(seed, "m/44'/0'/0'", 5)
    expect(keys.map((k) => k.path)).toEqual([0, 1, 2, 3, 4].map((i) => `m/44'/0'/0'/0/${i}`))
  })
})

describe('parsePath', () => {
  it('parses hardened and normal indices', () => {
    expect(parsePath("m/84'/0h/0H/1")).toEqual({ valid: true, path: "m/84'/0'/0'/1", indices: [84 + H, H, H, 1] })
    expect(parsePath('m')).toEqual({ valid: true, path: 'm', indices: [] })
  })

  it('reports errors', () => {
    expect(parsePath('').error).toBe('Empty path')
    expect(parsePath("44'/0'").error).toMatch(/start with 'm'/)
    expect(parsePath("m/44'/x").error).toMatch(/Invalid path segment "x"/)
    expect(parsePath('m//0').error).toMatch(/Invalid path segment ""/)
    expect(parsePath('m/2147483648').error).toMatch(/too large/)
  })

  it('round-trips through formatPath', () => {
    expect(formatPath(parsePath("m/86'/0'/0'").indices!)).toBe("m/86'/0'/0'")
  })
})

describe('purpose helpers', () => {
  it('maps purposes to address types and key prefixes', () => {
    expect(purposeOf([86 + H, H])).toBe(86)
    expect(purposeOf([5])).toBeUndefined()
    expect([44, 49, 84, 86, 0, undefined].map(addressTypeForPurpose)).toEqual(['p2pkh', 'p2sh-p2wpkh', 'p2wpkh', 'p2tr', 'p2pkh', 'p2pkh'])
    expect([44, 49, 84, 86].map(prefixForPurpose)).toEqual(['xprv', 'yprv', 'zprv', 'xprv'])
  })

  it('throws for invalid paths', () => {
    expect(() => accountKeys(new Uint8Array(64), 'bad')).toThrow()
    expect(() => deriveReceiveAddresses(new Uint8Array(64), 'bad', 1)).toThrow()
  })
})
