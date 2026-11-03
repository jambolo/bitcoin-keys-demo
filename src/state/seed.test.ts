// @vitest-environment node
import { describe, expect, it } from 'vitest'
import { DEFAULT_DERIVATION_PATH, DERIVED_ADDRESS_COUNT, derivePath, pathSummary, seedAnalysis, seedDerivation, WORD_COUNT_OPTIONS } from './seed'

const ABANDON_ABOUT = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'

describe('seedAnalysis', () => {
  it('is undefined for blank input and analyzes otherwise', () => {
    expect(seedAnalysis('  ')).toBeUndefined()
    expect(seedAnalysis(ABANDON_ABOUT)).toMatchObject({ valid: true, wordCount: 12, entropyBits: 128 })
  })
})

describe('seedDerivation', () => {
  it('is undefined for blank input', async () => {
    expect(await seedDerivation({ phrase: ' ', passphrase: '', path: DEFAULT_DERIVATION_PATH })).toBeUndefined()
  })

  it('derives the BIP-86 example by default', async () => {
    const result = await seedDerivation({ phrase: ABANDON_ABOUT, passphrase: '', path: DEFAULT_DERIVATION_PATH })
    expect(result?.seedHex).toHaveLength(128)
    expect(result?.root.privateKey).toBe(
      'xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu',
    )
    expect(result?.accounts.map((a) => [a.path, a.prefix])).toEqual([
      ["m/44'/0'/0'", 'xprv'],
      ["m/49'/0'/0'", 'yprv'],
      ["m/84'/0'/0'", 'zprv'],
    ])
    expect(result?.accounts[2].publicKey).toBe(
      'zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs',
    )
    expect(result?.path.addressLabel).toBe('P2TR (Taproot)')
    expect(result?.path.children).toHaveLength(DERIVED_ADDRESS_COUNT)
    expect(result?.path.children?.[0].address).toBe('bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr')
  })

  it('changes with the passphrase', async () => {
    const plain = await seedDerivation({ phrase: ABANDON_ABOUT, passphrase: '', path: DEFAULT_DERIVATION_PATH })
    const salted = await seedDerivation({ phrase: ABANDON_ABOUT, passphrase: 'TREZOR', path: DEFAULT_DERIVATION_PATH })
    expect(salted?.seedHex).toBe(
      'c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04',
    )
    expect(salted?.seedHex).not.toBe(plain?.seedHex)
  })

  it('reports an invalid path without failing the rest', async () => {
    const result = await seedDerivation({ phrase: ABANDON_ABOUT, passphrase: '', path: 'x/1' })
    expect(result?.path).toEqual({ error: "Path must start with 'm'" })
    expect(result?.root).toBeDefined()
  })
})

describe('pathSummary', () => {
  it('reports the address type or the path error', () => {
    expect(pathSummary("m/49'/0'/0'")).toEqual({ addressLabel: 'P2SH-P2WPKH (Nested SegWit)' })
    expect(pathSummary("m/49'/x")).toEqual({ error: 'Invalid path segment "x"' })
  })
})

describe('derivePath', () => {
  it('uses the address type for the purpose', () => {
    expect(derivePath(new Uint8Array(64).fill(1), "m/84'/0'/0'").addressLabel).toBe('P2WPKH (Native SegWit)')
  })
})

describe('WORD_COUNT_OPTIONS', () => {
  it('lists the valid word counts', () => {
    expect(WORD_COUNT_OPTIONS).toEqual([12, 15, 18, 21, 24])
  })
})
