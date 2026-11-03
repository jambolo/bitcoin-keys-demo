// @vitest-environment node
import { describe, expect, it } from 'vitest'
import {
  addressView,
  derivedAddresses,
  editDecodeInput,
  editHash,
  editHex,
  editPublicKey,
  editValidationInput,
  editWif,
  INITIAL_ADDRESS_STATE,
  syncAddress,
} from './address'
import { encodeWif } from '@/lib/keys'
import { addressesFromPublicKey } from '@/lib/address'

const KEY_ONE = '0000000000000000000000000000000000000000000000000000000000000001'
const WIF_ONE = encodeWif(KEY_ONE, true)
const WIF_ONE_UNCOMPRESSED = encodeWif(KEY_ONE, false)
const G = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'
const G_HASH = '751e76e8199196d454941c45d1b3a323f1433bd6'
const G_P2TR = addressesFromPublicKey(G).find((a) => a.type === 'p2tr')!.address!
const BIP84_PUBKEY = '0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c'
const BIP84_HASH = 'c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2'

const withKeyOne = editWif(INITIAL_ADDRESS_STATE, WIF_ONE)

describe('editWif', () => {
  it('derives hex, public key, hash, and the validation input', () => {
    expect(withKeyOne).toMatchObject({ keySource: WIF_ONE, hex: KEY_ONE, publicKey: G, hash: G_HASH, compressed: true })
    expect(withKeyOne.validationInput.value).toBe(G_P2TR)
  })

  it('derives an uncompressed public key from an uncompressed WIF', () => {
    const state = editWif(INITIAL_ADDRESS_STATE, WIF_ONE_UNCOMPRESSED)
    expect(state.publicKey).toMatch(/^04/)
    expect(state.compressed).toBe(false)
  })

  it('clears everything downstream while the WIF is invalid', () => {
    const state = editWif(withKeyOne, WIF_ONE.slice(0, -2))
    expect(state).toMatchObject({ keySource: '', hex: '', publicKey: '', hash: '' })
    expect(state.validationInput.value).toBe('')
  })
})

describe('editHex', () => {
  it('derives the WIF with the current compression and everything downstream', () => {
    expect(editHex(INITIAL_ADDRESS_STATE, KEY_ONE)).toMatchObject({ wif: WIF_ONE, keySource: WIF_ONE, publicKey: G, hash: G_HASH })
    const uncompressed = editWif(INITIAL_ADDRESS_STATE, WIF_ONE_UNCOMPRESSED)
    expect(editHex(uncompressed, KEY_ONE).wif).toBe(WIF_ONE_UNCOMPRESSED)
  })

  it('clears the WIF and everything downstream while the hex is invalid', () => {
    expect(editHex(withKeyOne, '12')).toMatchObject({ hex: '12', wif: '', keySource: '', publicKey: '', hash: '' })
  })
})

describe('editPublicKey', () => {
  it('derives the hash and clears the unrelated private key', () => {
    const state = editPublicKey(withKeyOne, BIP84_PUBKEY)
    expect(state).toMatchObject({ publicKey: BIP84_PUBKEY, hash: BIP84_HASH, wif: '', hex: '' })
    expect(state.keySource).toBe(WIF_ONE)
  })

  it('keeps the private key when the public key still matches it', () => {
    expect(editPublicKey(withKeyOne, G.toUpperCase())).toMatchObject({ wif: WIF_ONE, hex: KEY_ONE })
  })

  it('clears the hash while the public key is invalid', () => {
    expect(editPublicKey(withKeyOne, '02ab')).toMatchObject({ publicKey: '02ab', hash: '', wif: '', hex: '' })
  })
})

describe('editHash', () => {
  it('clears the unrelated public and private keys', () => {
    expect(editHash(withKeyOne, BIP84_HASH)).toMatchObject({ hash: BIP84_HASH, publicKey: '', wif: '', hex: '' })
  })

  it('keeps upstream fields when the hash still matches', () => {
    expect(editHash(withKeyOne, G_HASH.toUpperCase())).toMatchObject({ publicKey: G, wif: WIF_ONE })
  })

  it('falls back to the P2PKH address for the validation input', () => {
    const state = editHash(INITIAL_ADDRESS_STATE, G_HASH)
    expect(state.validationInput.value).toBe('1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH')
  })
})

describe('validation input', () => {
  it('keeps a user override until the addresses change', () => {
    const edited = editValidationInput(withKeyOne, 'typed')
    expect(edited.validationInput.value).toBe('typed')
    expect(syncAddress(edited, WIF_ONE).validationInput.value).toBe('typed')
    expect(editPublicKey(edited, BIP84_PUBKEY).validationInput.value).toMatch(/^bc1p/)
  })
})

describe('syncAddress', () => {
  it('adopts the shared key, is idempotent, and leaves the decode input alone', () => {
    const state = syncAddress(editDecodeInput(INITIAL_ADDRESS_STATE, 'x'), WIF_ONE)
    expect(state).toMatchObject({ wif: WIF_ONE, publicKey: G, decodeInput: 'x' })
    expect(syncAddress(state, WIF_ONE)).toBe(state)
  })

  it('keeps local edits made while the shared key is unchanged', () => {
    const edited = editHash(withKeyOne, BIP84_HASH)
    expect(syncAddress(edited, WIF_ONE)).toBe(edited)
  })

  it('re-derives everything when the shared key changes', () => {
    const edited = editHash(withKeyOne, BIP84_HASH)
    const other = encodeWif('0000000000000000000000000000000000000000000000000000000000000002', true)
    expect(syncAddress(edited, other)).toMatchObject({ wif: other, keySource: other, hash: expect.not.stringMatching(BIP84_HASH) })
  })
})

describe('derivedAddresses', () => {
  it('prefers the public key, then the hash', () => {
    expect(derivedAddresses(withKeyOne)?.map((a) => a.address)).toEqual(addressesFromPublicKey(G).map((a) => a.address))
    expect(derivedAddresses(editHash(INITIAL_ADDRESS_STATE, G_HASH))?.[3].unavailable).toBeDefined()
    expect(derivedAddresses(INITIAL_ADDRESS_STATE)).toBeUndefined()
  })
})

describe('addressView', () => {
  it('reports the address source, decoding, and validation', () => {
    const state = editValidationInput(editDecodeInput(withKeyOne, G_P2TR), 'bc1qbad')
    const view = addressView(state)
    expect(view.addressSource).toBe('public key')
    expect(view.decoding).toMatchObject({ valid: true, type: 'p2tr' })
    expect(view.validation?.valid).toBe(false)
  })

  it('reports field errors', () => {
    let state = editWif(INITIAL_ADDRESS_STATE, 'bad')
    state = { ...state, hex: 'zz', publicKey: '07', hash: '12' }
    const view = addressView(state)
    expect(view.wifError).toBeDefined()
    expect(view.hexError).toMatch(/hexadecimal/)
    expect(view.publicKeyError).toMatch(/prefix/)
    expect(view.hashError).toMatch(/40 hex/)
    expect(view.addresses).toBeUndefined()
  })

  it('uses the hash when there is no public key', () => {
    expect(addressView(editHash(INITIAL_ADDRESS_STATE, G_HASH)).addressSource).toBe('public key hash')
  })
})
