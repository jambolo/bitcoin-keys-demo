// Address page: state transitions and view model
import {
  addressesFromHash160,
  addressesFromPublicKey,
  decodeAddress,
  publicKeyHash,
  validateAddress,
  validateHash160,
  type AddressDecoding,
  type DerivedAddress,
} from '@/lib/address'
import { decodeWif, derivePublicKey, encodeWif, validatePrivateKeyHex, validatePublicKey } from '@/lib/keys'
import { EMPTY_FIELD, overrideDerived, resolveDerived, type DerivedField } from './derived'

// Derivation chain: WIF ⇄ hex → public key → public key hash → addresses
export interface AddressState {
  keySource: string
  compressed: boolean
  wif: string
  hex: string
  publicKey: string
  hash: string
  decodeInput: string
  validationInput: DerivedField
}

export const INITIAL_ADDRESS_STATE: AddressState = {
  keySource: '',
  compressed: true,
  wif: '',
  hex: '',
  publicKey: '',
  hash: '',
  decodeInput: '',
  validationInput: EMPTY_FIELD,
}

// Addresses from the most specific valid field
export function derivedAddresses(state: AddressState): DerivedAddress[] | undefined {
  if (validatePublicKey(state.publicKey).valid) return addressesFromPublicKey(state.publicKey)
  if (validateHash160(state.hash).valid) return addressesFromHash160(state.hash)
  return undefined
}

// Parent of the validation input: the Taproot address, or P2PKH when only a hash is known
function preferredAddress(state: AddressState): string {
  const addresses = derivedAddresses(state)
  if (!addresses) return ''
  return addresses.find((a) => a.type === 'p2tr')?.address ?? addresses.find((a) => a.type === 'p2pkh')?.address ?? ''
}

function finish(state: AddressState): AddressState {
  return { ...state, validationInput: resolveDerived(state.validationInput, preferredAddress(state)) }
}

function keyFields(privateKeyHex: string, compressed: boolean) {
  const publicKey = derivePublicKey(privateKeyHex, compressed)
  return { publicKey, hash: publicKeyHash(publicKey) }
}

export function editWif(state: AddressState, wif: string): AddressState {
  const decoded = decodeWif(wif)
  if (!decoded.valid) return finish({ ...state, wif, keySource: '', hex: '', publicKey: '', hash: '' })
  return finish({
    ...state,
    wif,
    keySource: wif,
    compressed: decoded.compressed!,
    hex: decoded.privateKeyHex!,
    ...keyFields(decoded.privateKeyHex!, decoded.compressed!),
  })
}

export function editHex(state: AddressState, hex: string): AddressState {
  if (!validatePrivateKeyHex(hex).valid) return finish({ ...state, hex, keySource: '', wif: '', publicKey: '', hash: '' })
  const wif = encodeWif(hex, state.compressed)
  return finish({ ...state, hex, wif, keySource: wif, ...keyFields(hex, state.compressed) })
}

// The private key's public key, if the WIF field holds a valid key
function currentKeyPublicKey(state: AddressState): string | undefined {
  const decoded = decodeWif(state.wif)
  return decoded.valid ? derivePublicKey(decoded.privateKeyHex!, decoded.compressed!) : undefined
}

export function editPublicKey(state: AddressState, publicKey: string): AddressState {
  const valid = validatePublicKey(publicKey).valid
  const hash = valid ? publicKeyHash(publicKey) : ''
  const matchesKey = currentKeyPublicKey(state)?.toLowerCase() === publicKey.toLowerCase()
  const upstream = matchesKey ? {} : { wif: '', hex: '' }
  return finish({ ...state, ...upstream, publicKey, hash })
}

export function editHash(state: AddressState, hash: string): AddressState {
  const matchesKey = validatePublicKey(state.publicKey).valid && publicKeyHash(state.publicKey) === hash.toLowerCase()
  const upstream = matchesKey ? {} : { wif: '', hex: '', publicKey: '' }
  return finish({ ...state, ...upstream, hash })
}

export function editDecodeInput(state: AddressState, decodeInput: string): AddressState {
  return { ...state, decodeInput }
}

export function editValidationInput(state: AddressState, value: string): AddressState {
  return { ...state, validationInput: overrideDerived(state.validationInput, value) }
}

export function syncAddress(state: AddressState, sharedWif: string): AddressState {
  if (sharedWif === state.keySource) return state
  return editWif(state, sharedWif)
}

export interface AddressView {
  wifError?: string
  hexError?: string
  publicKeyError?: string
  hashError?: string
  addressSource?: 'public key' | 'public key hash'
  addresses?: DerivedAddress[]
  decoding?: AddressDecoding
  validation?: ReturnType<typeof validateAddress>
}

export function addressView(state: AddressState): AddressView {
  const view: AddressView = {}
  if (state.wif) view.wifError = decodeWif(state.wif).error
  if (state.hex) view.hexError = validatePrivateKeyHex(state.hex).error
  if (state.publicKey) view.publicKeyError = validatePublicKey(state.publicKey).error
  if (state.hash) view.hashError = validateHash160(state.hash).error

  view.addresses = derivedAddresses(state)
  if (view.addresses) view.addressSource = validatePublicKey(state.publicKey).valid ? 'public key' : 'public key hash'

  if (state.decodeInput) view.decoding = decodeAddress(state.decodeInput)
  if (state.validationInput.value) view.validation = validateAddress(state.validationInput.value)
  return view
}
