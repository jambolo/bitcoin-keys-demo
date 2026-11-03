// @vitest-environment node
import { describe, expect, it } from 'vitest'
import { BASE58_ALPHABET } from './base58'
import { generateMiniKey, miniKeyToPrivateKey, validateMiniKey } from './mini-key'

// Bitcoin wiki "Mini private key format" example
const WIKI_MINI_KEY = 'S6c56bnXQiBjk9mqSYE7ykVQ7NzrRy'
const WIKI_PRIVATE_KEY = '4c7a9640c72dc2099f23715d0c8a0d8a35f8906e3cab61dd3f78b67bf887c9ab'
const WIKI_CHECK_HASH = '000f2453798ad4f951eecced2242eaef3e1cbc8a7c813c203ac7ffe57060355d'

function ruleResults(miniKey: string) {
  return Object.fromEntries(validateMiniKey(miniKey).rules.map((rule) => [rule.id, rule.passed]))
}

describe('validateMiniKey', () => {
  it('accepts the wiki example and reports the check hash', () => {
    const result = validateMiniKey(WIKI_MINI_KEY)
    expect(result.valid).toBe(true)
    expect(result.error).toBeUndefined()
    expect(result.checkHash).toBe(WIKI_CHECK_HASH)
    expect(result.rules.every((rule) => rule.passed)).toBe(true)
  })

  it('rejects a wrong length', () => {
    expect(validateMiniKey(WIKI_MINI_KEY.slice(0, -1)).error).toMatch(/got 29/)
    expect(ruleResults(WIKI_MINI_KEY.slice(0, -1)).length).toBe(false)
  })

  it('rejects a missing S prefix', () => {
    const key = 'T' + WIKI_MINI_KEY.slice(1)
    expect(validateMiniKey(key).error).toMatch(/'S'/)
    expect(ruleResults(key)).toMatchObject({ length: true, prefix: false })
  })

  it('rejects non-Base58 characters', () => {
    const key = WIKI_MINI_KEY.slice(0, -1) + '0'
    expect(validateMiniKey(key).error).toMatch(/Base58/)
    expect(ruleResults(key)).toMatchObject({ alphabet: false, check: false })
  })

  it('rejects a typo that fails the hash check', () => {
    const key = WIKI_MINI_KEY.slice(0, -1) + 'z'
    expect(validateMiniKey(key).error).toMatch(/Typo check failed/)
    expect(ruleResults(key)).toEqual({ length: true, prefix: true, alphabet: true, check: false })
  })

  it('accepts a well-formed legacy 22-character key', () => {
    let legacy = ''
    for (let i = 0; !legacy; i++) {
      const candidate = 'S' + i.toString().padStart(21, '1').replace(/0/g, 'z')
      if (validateMiniKey(candidate).valid) legacy = candidate
    }
    expect(legacy).toHaveLength(22)
  })
})

describe('miniKeyToPrivateKey', () => {
  it('returns SHA256 of the mini key', () => {
    expect(miniKeyToPrivateKey(WIKI_MINI_KEY)).toBe(WIKI_PRIVATE_KEY)
  })

  it('throws for an invalid mini key', () => {
    expect(() => miniKeyToPrivateKey('S123')).toThrow()
  })
})

describe('generateMiniKey', () => {
  it('generates valid 30-character keys from the Base58 alphabet', () => {
    for (let i = 0; i < 5; i++) {
      const key = generateMiniKey()
      expect(key).toHaveLength(30)
      expect(key[0]).toBe('S')
      expect([...key].every((c) => BASE58_ALPHABET.includes(c))).toBe(true)
      expect(validateMiniKey(key).valid).toBe(true)
    }
  })
})
