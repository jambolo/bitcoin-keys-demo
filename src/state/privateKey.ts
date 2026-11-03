// Private Key page: state transitions and view model
import { decodeWif, encodeWif, validatePrivateKeyHex, validateWif, wifSteps, type Validation, type WifDecoding, type WifSteps } from '@/lib/keys'
import { EMPTY_FIELD, overrideDerived, resolveDerived, type DerivedField } from './derived'

export interface PrivateKeyState {
  // Shared WIF this state reflects ('' when there is no valid key)
  keySource: string
  // Compression of the current key, kept when the hex is edited
  compressed: boolean
  hex: string
  decodeInput: DerivedField
  validationInput: DerivedField
}

export const INITIAL_PRIVATE_KEY_STATE: PrivateKeyState = {
  keySource: '',
  compressed: true,
  hex: '',
  decodeInput: EMPTY_FIELD,
  validationInput: EMPTY_FIELD,
}

function withKey(state: PrivateKeyState, keySource: string): PrivateKeyState {
  return {
    ...state,
    keySource,
    decodeInput: resolveDerived(state.decodeInput, keySource),
    validationInput: resolveDerived(state.validationInput, keySource),
  }
}

// The user edits the hex private key
export function editHex(state: PrivateKeyState, hex: string): PrivateKeyState {
  const keySource = validatePrivateKeyHex(hex).valid ? encodeWif(hex, state.compressed) : ''
  return withKey({ ...state, hex }, keySource)
}

// The shared key changed (on another page, in another window, or on mount)
export function syncPrivateKey(state: PrivateKeyState, sharedWif: string): PrivateKeyState {
  if (sharedWif === state.keySource) return state
  const decoded = decodeWif(sharedWif)
  if (!decoded.valid) return withKey({ ...state, hex: '' }, '')
  return withKey({ ...state, hex: decoded.privateKeyHex!, compressed: decoded.compressed! }, sharedWif)
}

export function editDecodeInput(state: PrivateKeyState, value: string): PrivateKeyState {
  return { ...state, decodeInput: overrideDerived(state.decodeInput, value) }
}

export function editValidationInput(state: PrivateKeyState, value: string): PrivateKeyState {
  return { ...state, validationInput: overrideDerived(state.validationInput, value) }
}

export interface PrivateKeyView {
  hexError?: string
  encoding?: { compressed: WifSteps; uncompressed: WifSteps }
  decoding?: WifDecoding
  validation?: Validation
}

export function privateKeyView(state: PrivateKeyState): PrivateKeyView {
  const view: PrivateKeyView = {}
  if (state.hex) {
    const hexValidation = validatePrivateKeyHex(state.hex)
    if (hexValidation.valid) {
      view.encoding = { compressed: wifSteps(state.hex, true), uncompressed: wifSteps(state.hex, false) }
    } else {
      view.hexError = hexValidation.error
    }
  }
  if (state.decodeInput.value) view.decoding = decodeWif(state.decodeInput.value)
  if (state.validationInput.value) view.validation = validateWif(state.validationInput.value)
  return view
}
