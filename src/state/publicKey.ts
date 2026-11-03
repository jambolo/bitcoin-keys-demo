// Public Key page: state transitions and view model
import {
  decodeWif,
  derivePublicKey,
  describePublicKey,
  validatePublicKey,
  type PublicKeyDescription,
  type Validation,
} from '@/lib/keys'
import { EMPTY_FIELD, overrideDerived, resolveDerived, type DerivedField } from './derived'

export interface PublicKeyState {
  keySource: string
  wif: string
  validationInput: DerivedField
}

export const INITIAL_PUBLIC_KEY_STATE: PublicKeyState = {
  keySource: '',
  wif: '',
  validationInput: EMPTY_FIELD,
}

export interface DerivedPublicKey {
  privateKeyHex: string
  compressed: boolean
  publicKey: string
  description: PublicKeyDescription
}

export function derivePublicKeyFromWif(wif: string): DerivedPublicKey | undefined {
  const decoded = decodeWif(wif)
  if (!decoded.valid) return undefined
  const publicKey = derivePublicKey(decoded.privateKeyHex!, decoded.compressed!)
  return {
    privateKeyHex: decoded.privateKeyHex!,
    compressed: decoded.compressed!,
    publicKey,
    description: describePublicKey(publicKey),
  }
}

function withKey(state: PublicKeyState, wif: string): PublicKeyState {
  const derived = derivePublicKeyFromWif(wif)
  return {
    ...state,
    wif,
    keySource: derived ? wif : '',
    validationInput: resolveDerived(state.validationInput, derived?.publicKey ?? ''),
  }
}

export function editWif(state: PublicKeyState, wif: string): PublicKeyState {
  return withKey(state, wif)
}

export function syncPublicKey(state: PublicKeyState, sharedWif: string): PublicKeyState {
  if (sharedWif === state.keySource) return state
  return withKey(state, sharedWif)
}

export function editValidationInput(state: PublicKeyState, value: string): PublicKeyState {
  return { ...state, validationInput: overrideDerived(state.validationInput, value) }
}

export interface PublicKeyView {
  wifError?: string
  derived?: DerivedPublicKey
  validation?: Validation
  validatedKey?: PublicKeyDescription
}

export function publicKeyView(state: PublicKeyState): PublicKeyView {
  const view: PublicKeyView = {}
  if (state.wif) {
    view.derived = derivePublicKeyFromWif(state.wif)
    if (!view.derived) view.wifError = decodeWif(state.wif).error
  }
  const input = state.validationInput.value
  if (input) {
    view.validation = validatePublicKey(input)
    if (view.validation.valid) view.validatedKey = describePublicKey(input)
  }
  return view
}
