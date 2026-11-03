// @vitest-environment node
import { describe, expect, it } from 'vitest'
import { miniKeyView } from './miniKey'
import { encodeWif } from '@/lib/keys'

const WIKI_MINI_KEY = 'S6c56bnXQiBjk9mqSYE7ykVQ7NzrRy'
const WIKI_PRIVATE_KEY = '4c7a9640c72dc2099f23715d0c8a0d8a35f8906e3cab61dd3f78b67bf887c9ab'

describe('miniKeyView', () => {
  it('is empty without input', () => {
    expect(miniKeyView('')).toEqual({})
  })

  it('derives the full key chain from a valid mini key', () => {
    const { validation, derivation } = miniKeyView(WIKI_MINI_KEY)
    expect(validation?.valid).toBe(true)
    expect(derivation).toMatchObject({
      privateKeyHex: WIKI_PRIVATE_KEY,
      compressedWif: encodeWif(WIKI_PRIVATE_KEY, true),
      uncompressedWif: encodeWif(WIKI_PRIVATE_KEY, false),
    })
    expect(derivation?.uncompressedPublicKey).toMatch(/^04/)
    expect(derivation?.compressedPublicKey).toMatch(/^0[23]/)
    expect(derivation?.addresses).toHaveLength(2)
    expect(derivation?.addresses[0].address).not.toBe(derivation?.addresses[1].address)
    expect(derivation?.addresses.every((a) => a.address.startsWith('1'))).toBe(true)
  })

  it('reports validation without a derivation for an invalid key', () => {
    const view = miniKeyView('S123')
    expect(view.validation?.valid).toBe(false)
    expect(view.derivation).toBeUndefined()
  })
})
