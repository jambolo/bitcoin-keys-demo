// Seed Phrase page: view model
import { analyzeMnemonic, mnemonicToSeed, VALID_WORD_COUNTS, type MnemonicAnalysis } from '@/lib/bip39'
import { bytesToHex } from '@/lib/hash'
import {
  accountKeys,
  addressTypeForPurpose,
  deriveReceiveAddresses,
  parsePath,
  purposeOf,
  rootKey,
  STANDARD_ACCOUNT_PATHS,
  type DerivedChildKey,
  type ExtendedKeyPair,
} from '@/lib/hd'
import { ADDRESS_TYPE_LABELS } from '@/lib/address'

export const WORD_COUNT_OPTIONS: readonly number[] = VALID_WORD_COUNTS
export const DEFAULT_DERIVATION_PATH = "m/86'/0'/0'"
export const DERIVED_ADDRESS_COUNT = 5

export interface SeedInputs {
  phrase: string
  passphrase: string
  path: string
}

export interface LabeledKeyPair extends ExtendedKeyPair {
  label: string
}

export interface PathDerivation {
  error?: string
  addressLabel?: string
  account?: ExtendedKeyPair
  children?: DerivedChildKey[]
}

export interface SeedDerivation {
  seedHex: string
  root: ExtendedKeyPair
  accounts: LabeledKeyPair[]
  path: PathDerivation
}

export function seedAnalysis(phrase: string): MnemonicAnalysis | undefined {
  return phrase.trim() ? analyzeMnemonic(phrase) : undefined
}

// Synchronous path check, so the path field gives immediate feedback while the seed is derived
export function pathSummary(path: string): { error?: string; addressLabel?: string } {
  const parsed = parsePath(path)
  if (!parsed.valid) return { error: parsed.error }
  return { addressLabel: ADDRESS_TYPE_LABELS[addressTypeForPurpose(purposeOf(parsed.indices!))] }
}

export function derivePath(seed: Uint8Array, path: string): PathDerivation {
  const parsed = parsePath(path)
  if (!parsed.valid) return { error: parsed.error }
  return {
    addressLabel: ADDRESS_TYPE_LABELS[addressTypeForPurpose(purposeOf(parsed.indices!))],
    account: accountKeys(seed, parsed.path!),
    children: deriveReceiveAddresses(seed, parsed.path!, DERIVED_ADDRESS_COUNT),
  }
}

// Everything derived from the seed (PBKDF2 makes this async)
export async function seedDerivation({ phrase, passphrase, path }: SeedInputs): Promise<SeedDerivation | undefined> {
  if (!phrase.trim()) return undefined
  const seed = await mnemonicToSeed(phrase, passphrase)
  const accounts = STANDARD_ACCOUNT_PATHS.filter((p) => p.purpose !== 86).map((p) => ({
    ...accountKeys(seed, p.path),
    label: `BIP-${p.purpose}, ${p.description}`,
  }))
  return {
    seedHex: bytesToHex(seed),
    root: rootKey(seed),
    accounts,
    path: derivePath(seed, path),
  }
}
