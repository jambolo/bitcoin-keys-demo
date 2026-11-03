// @vitest-environment node
import { describe, expect, it } from 'vitest'
import {
  editDecodeInput,
  editHex,
  editValidationInput,
  INITIAL_PRIVATE_KEY_STATE,
  privateKeyView,
  syncPrivateKey,
} from './privateKey'
import { encodeWif } from '@/lib/keys'

const KEY_A = '0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d'
const KEY_B = '0000000000000000000000000000000000000000000000000000000000000001'
const WIF_A = encodeWif(KEY_A, true)
const WIF_A_UNCOMPRESSED = encodeWif(KEY_A, false)
const WIF_B = encodeWif(KEY_B, true)

describe('editHex', () => {
  it('derives the key, decode input, and validation input from a valid hex key', () => {
    const state = editHex(INITIAL_PRIVATE_KEY_STATE, KEY_A)
    expect(state.keySource).toBe(WIF_A)
    expect(state.decodeInput.value).toBe(WIF_A)
    expect(state.validationInput.value).toBe(WIF_A)
  })

  it('clears derived fields while the hex is invalid', () => {
    const state = editHex(editHex(INITIAL_PRIVATE_KEY_STATE, KEY_A), KEY_A.slice(0, 10))
    expect(state.hex).toBe(KEY_A.slice(0, 10))
    expect(state.keySource).toBe('')
    expect(state.decodeInput.value).toBe('')
    expect(state.validationInput.value).toBe('')
  })

  it('keeps an empty field empty', () => {
    expect(editHex(editHex(INITIAL_PRIVATE_KEY_STATE, KEY_A), '').hex).toBe('')
  })

  it('keeps the compression of the current key', () => {
    const synced = syncPrivateKey(INITIAL_PRIVATE_KEY_STATE, encodeWif(KEY_B, false))
    expect(editHex(synced, KEY_A).keySource).toBe(WIF_A_UNCOMPRESSED)
  })

  it('replaces user overrides when the key changes', () => {
    let state = editHex(INITIAL_PRIVATE_KEY_STATE, KEY_A)
    state = editDecodeInput(state, 'typed')
    state = editValidationInput(state, 'typed too')
    state = editHex(state, KEY_B)
    expect(state.decodeInput.value).toBe(WIF_B)
    expect(state.validationInput.value).toBe(WIF_B)
  })
})

describe('child overrides', () => {
  it('keep the user value while the key is unchanged', () => {
    let state = editHex(INITIAL_PRIVATE_KEY_STATE, KEY_A)
    state = editDecodeInput(state, 'typed')
    state = editValidationInput(state, 'other')
    expect(state.decodeInput.value).toBe('typed')
    expect(state.validationInput.value).toBe('other')
    expect(syncPrivateKey(state, WIF_A)).toBe(state)
  })
})

describe('syncPrivateKey', () => {
  it('adopts a new shared key', () => {
    const state = syncPrivateKey(editHex(INITIAL_PRIVATE_KEY_STATE, KEY_A), WIF_B)
    expect(state.hex).toBe(KEY_B)
    expect(state.keySource).toBe(WIF_B)
    expect(state.decodeInput.value).toBe(WIF_B)
  })

  it('is idempotent', () => {
    const state = syncPrivateKey(INITIAL_PRIVATE_KEY_STATE, WIF_A)
    expect(syncPrivateKey(state, WIF_A)).toBe(state)
  })

  it('clears the page when the shared key is cleared', () => {
    const state = syncPrivateKey(editHex(INITIAL_PRIVATE_KEY_STATE, KEY_A), '')
    expect(state.hex).toBe('')
    expect(state.decodeInput.value).toBe('')
  })

  it('keeps invalid in-progress typing when the shared key is already empty', () => {
    const state = editHex(INITIAL_PRIVATE_KEY_STATE, 'abc')
    expect(syncPrivateKey(state, '')).toBe(state)
  })

  it('adopts the compression of the shared key', () => {
    expect(syncPrivateKey(INITIAL_PRIVATE_KEY_STATE, WIF_A_UNCOMPRESSED).compressed).toBe(false)
  })
})

describe('privateKeyView', () => {
  it('shows nothing for an empty page', () => {
    expect(privateKeyView(INITIAL_PRIVATE_KEY_STATE)).toEqual({})
  })

  it('shows both encodings, the decoding, and the validation for a valid key', () => {
    const view = privateKeyView(editHex(INITIAL_PRIVATE_KEY_STATE, KEY_A))
    expect(view.encoding?.compressed.wif).toBe(WIF_A)
    expect(view.encoding?.uncompressed.wif).toBe(WIF_A_UNCOMPRESSED)
    expect(view.decoding).toMatchObject({ valid: true, privateKeyHex: KEY_A, compressed: true })
    expect(view.validation).toEqual({ valid: true })
  })

  it('reports errors for invalid inputs', () => {
    let state = editHex(INITIAL_PRIVATE_KEY_STATE, 'zz')
    state = editDecodeInput(state, 'bad')
    state = editValidationInput(state, 'bad')
    const view = privateKeyView(state)
    expect(view.hexError).toMatch(/hexadecimal/)
    expect(view.encoding).toBeUndefined()
    expect(view.decoding?.valid).toBe(false)
    expect(view.validation?.valid).toBe(false)
  })
})
