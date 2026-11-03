// @vitest-environment node
import { describe, expect, it } from 'vitest'
import { derivePublicKeyFromWif, editValidationInput, editWif, INITIAL_PUBLIC_KEY_STATE, publicKeyView, syncPublicKey } from './publicKey'
import { encodeWif } from '@/lib/keys'

const KEY_ONE = '0000000000000000000000000000000000000000000000000000000000000001'
const WIF_ONE = encodeWif(KEY_ONE, true)
const WIF_ONE_UNCOMPRESSED = encodeWif(KEY_ONE, false)
const G = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'
const G_UNCOMPRESSED =
  '0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8'
const BIP84_WIF = 'KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d'
const BIP84_PUBKEY = '0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c'

describe('derivePublicKeyFromWif', () => {
  it('detects compression from the WIF', () => {
    expect(derivePublicKeyFromWif(WIF_ONE)).toMatchObject({ privateKeyHex: KEY_ONE, compressed: true, publicKey: G })
    expect(derivePublicKeyFromWif(WIF_ONE_UNCOMPRESSED)).toMatchObject({ compressed: false, publicKey: G_UNCOMPRESSED })
  })

  it('returns undefined for an invalid WIF', () => {
    expect(derivePublicKeyFromWif('nope')).toBeUndefined()
  })
})

describe('editWif', () => {
  it('derives the validation input from the derived public key', () => {
    const state = editWif(INITIAL_PUBLIC_KEY_STATE, BIP84_WIF)
    expect(state.keySource).toBe(BIP84_WIF)
    expect(state.validationInput.value).toBe(BIP84_PUBKEY)
  })

  it('clears the validation input and the key while the WIF is invalid', () => {
    const state = editWif(editWif(INITIAL_PUBLIC_KEY_STATE, BIP84_WIF), BIP84_WIF.slice(0, -1))
    expect(state.keySource).toBe('')
    expect(state.validationInput.value).toBe('')
  })

  it('replaces a user override when the key changes', () => {
    let state = editWif(INITIAL_PUBLIC_KEY_STATE, BIP84_WIF)
    state = editValidationInput(state, '02abc')
    expect(state.validationInput.value).toBe('02abc')
    state = editWif(state, WIF_ONE)
    expect(state.validationInput.value).toBe(G)
  })
})

describe('syncPublicKey', () => {
  it('adopts the shared key and is idempotent', () => {
    const state = syncPublicKey(INITIAL_PUBLIC_KEY_STATE, WIF_ONE)
    expect(state.wif).toBe(WIF_ONE)
    expect(state.validationInput.value).toBe(G)
    expect(syncPublicKey(state, WIF_ONE)).toBe(state)
  })

  it('keeps a user override when the shared key is unchanged', () => {
    const state = editValidationInput(syncPublicKey(INITIAL_PUBLIC_KEY_STATE, WIF_ONE), 'typed')
    expect(syncPublicKey(state, WIF_ONE).validationInput.value).toBe('typed')
  })

  it('clears the page when the shared key is cleared', () => {
    const state = syncPublicKey(syncPublicKey(INITIAL_PUBLIC_KEY_STATE, WIF_ONE), '')
    expect(state.wif).toBe('')
    expect(state.validationInput.value).toBe('')
  })
})

describe('publicKeyView', () => {
  it('shows the derivation and validation of a valid key', () => {
    const view = publicKeyView(editWif(INITIAL_PUBLIC_KEY_STATE, BIP84_WIF))
    expect(view.derived?.publicKey).toBe(BIP84_PUBKEY)
    expect(view.derived?.description.yParity).toBe('odd')
    expect(view.validation).toEqual({ valid: true })
    expect(view.validatedKey?.byteLength).toBe(33)
  })

  it('reports invalid inputs', () => {
    const state = editValidationInput(editWif(INITIAL_PUBLIC_KEY_STATE, 'abc'), '05abc')
    const view = publicKeyView(state)
    expect(view.wifError).toBeDefined()
    expect(view.derived).toBeUndefined()
    expect(view.validation?.error).toMatch(/Invalid prefix/)
    expect(view.validatedKey).toBeUndefined()
  })

  it('shows nothing for an empty page', () => {
    expect(publicKeyView(INITIAL_PUBLIC_KEY_STATE)).toEqual({})
  })
})
