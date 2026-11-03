// @vitest-environment node
import { describe, expect, it } from 'vitest'
import {
  analyzeMnemonic,
  generateMnemonic,
  mnemonicToEntropy,
  mnemonicToSeed,
  normalizeMnemonic,
  strengthForWordCount,
  validateMnemonic,
  WORDLIST,
} from './bip39'
import { bytesToHex } from './hash'
import { rootKey } from './hd'
import trezorVectors from '../test/vectors/bip39-trezor.json'

const ABANDON_ABOUT = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'

describe('wordlist', () => {
  it('is the 2048-word BIP-39 English list', () => {
    expect(WORDLIST).toHaveLength(2048)
    expect(WORDLIST[0]).toBe('abandon')
    expect(WORDLIST[2047]).toBe('zoo')
  })
})

describe('Trezor reference vectors (passphrase "TREZOR")', () => {
  it.each(trezorVectors.map((v) => [v.mnemonic.split(' ').length, v.entropy, v]))('%i words, entropy %s', async (_, __, vector) => {
    expect(validateMnemonic(vector.mnemonic)).toBe(true)
    expect(mnemonicToEntropy(vector.mnemonic)).toBe(vector.entropy)
    const seed = await mnemonicToSeed(vector.mnemonic, 'TREZOR')
    expect(bytesToHex(seed)).toBe(vector.seed)
    expect(rootKey(seed).privateKey).toBe(vector.rootXprv)
  })
})

describe('mnemonicToSeed', () => {
  it('produces a 64-byte seed that depends on the passphrase', async () => {
    const plain = await mnemonicToSeed(ABANDON_ABOUT)
    const withPassphrase = await mnemonicToSeed(ABANDON_ABOUT, 'TREZOR')
    expect(plain).toHaveLength(64)
    expect(bytesToHex(plain)).not.toBe(bytesToHex(withPassphrase))
  })

  it('accepts arbitrary text, as BIP-39 allows', async () => {
    expect(await mnemonicToSeed('not a valid phrase')).toHaveLength(64)
  })

  it('normalizes case and whitespace before hashing', async () => {
    const messy = `  ${ABANDON_ABOUT.toUpperCase().replace(/ /g, '  \n')}  `
    expect(bytesToHex(await mnemonicToSeed(messy))).toBe(bytesToHex(await mnemonicToSeed(ABANDON_ABOUT)))
  })
})

describe('generateMnemonic', () => {
  it.each([12, 15, 18, 21, 24])('generates a valid %i-word phrase', (count) => {
    const mnemonic = generateMnemonic(count)
    expect(mnemonic.split(' ')).toHaveLength(count)
    expect(validateMnemonic(mnemonic)).toBe(true)
  })

  it('rejects unsupported word counts', () => {
    expect(() => generateMnemonic(13)).toThrow()
  })
})

describe('strengthForWordCount', () => {
  it('maps word counts to entropy bits', () => {
    expect([12, 15, 18, 21, 24].map(strengthForWordCount)).toEqual([128, 160, 192, 224, 256])
  })
})

describe('normalizeMnemonic', () => {
  it('lowercases and collapses whitespace', () => {
    expect(normalizeMnemonic('  Abandon\tABOUT \n')).toBe('abandon about')
  })
})

describe('analyzeMnemonic', () => {
  it('describes a valid phrase', () => {
    expect(analyzeMnemonic(ABANDON_ABOUT)).toEqual({
      valid: true,
      wordCount: 12,
      unknownWords: [],
      entropyBits: 128,
      checksumBits: 4,
      entropy: '00000000000000000000000000000000',
      securityLevel: 'Standard (128-bit)',
    })
  })

  it('computes 24-word entropy and checksum bits', () => {
    const analysis = analyzeMnemonic(trezorVectors.find((v) => v.mnemonic.split(' ').length === 24)!.mnemonic)
    expect(analysis).toMatchObject({ valid: true, entropyBits: 256, checksumBits: 8 })
  })

  it('distinguishes a bad word count, unknown words, and a checksum failure', () => {
    expect(analyzeMnemonic('abandon abandon').error).toMatch(/Invalid word count: 2/)
    const unknown = analyzeMnemonic(ABANDON_ABOUT.replace('about', 'bitcoinz'))
    expect(unknown.error).toMatch(/bitcoinz/)
    expect(unknown.unknownWords).toEqual(['bitcoinz'])
    expect(analyzeMnemonic(ABANDON_ABOUT.replace('about', 'abandon')).error).toMatch(/Checksum mismatch/)
  })

  it('handles empty input', () => {
    expect(analyzeMnemonic('   ')).toEqual({ valid: false, error: 'Empty input', wordCount: 0, unknownWords: [] })
  })
})
