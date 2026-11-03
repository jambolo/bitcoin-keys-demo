// Mini private key format (Casascius)
import { secp256k1 } from '@noble/curves/secp256k1.js'
import { randomBytes } from '@noble/hashes/utils.js'
import { BASE58_ALPHABET, isBase58 } from './base58'
import { bytesToHex, sha256, utf8ToBytes } from './hash'
import type { Validation } from './keys'

export const MINI_KEY_LENGTH = 30
export const LEGACY_MINI_KEY_LENGTH = 22

export interface MiniKeyRule {
  id: 'length' | 'prefix' | 'alphabet' | 'check'
  description: string
  passed: boolean
}

export interface MiniKeyValidation extends Validation {
  rules: MiniKeyRule[]
  checkHash?: string
}

// Evaluates every mini key rule independently
export function validateMiniKey(miniKey: string): MiniKeyValidation {
  const lengthOk = miniKey.length === MINI_KEY_LENGTH || miniKey.length === LEGACY_MINI_KEY_LENGTH
  const prefixOk = miniKey.startsWith('S')
  const alphabetOk = isBase58(miniKey)
  const checkHash = alphabetOk ? bytesToHex(sha256(utf8ToBytes(miniKey + '?'))) : undefined
  const checkOk = checkHash !== undefined && checkHash.startsWith('00')

  const rules: MiniKeyRule[] = [
    { id: 'length', description: `Length is ${MINI_KEY_LENGTH} (or legacy ${LEGACY_MINI_KEY_LENGTH}) characters: ${miniKey.length}`, passed: lengthOk },
    { id: 'prefix', description: "Starts with 'S'", passed: prefixOk },
    { id: 'alphabet', description: 'All characters are in the Base58 alphabet', passed: alphabetOk },
    { id: 'check', description: "SHA256(minikey + '?') begins with 0x00", passed: checkOk },
  ]

  let error: string | undefined
  if (!lengthOk) error = `Must be ${MINI_KEY_LENGTH} characters (or ${LEGACY_MINI_KEY_LENGTH} for legacy keys); got ${miniKey.length}`
  else if (!prefixOk) error = "First character must be 'S'"
  else if (!alphabetOk) error = 'All characters must be in the Base58 alphabet'
  else if (!checkOk) error = "Typo check failed: SHA256(minikey + '?') does not begin with 0x00"

  return { valid: error === undefined, error, rules, checkHash }
}

// SHA256(minikey) is the private key; throws if the mini key is invalid
export function miniKeyToPrivateKey(miniKey: string): string {
  const validation = validateMiniKey(miniKey)
  if (!validation.valid) throw new Error(validation.error)
  const privateKey = sha256(utf8ToBytes(miniKey))
  if (!secp256k1.utils.isValidSecretKey(privateKey)) throw new Error('Derived private key is out of range')
  return bytesToHex(privateKey)
}

// Uniform random Base58 character via rejection sampling
function randomBase58Char(): string {
  const limit = 256 - (256 % BASE58_ALPHABET.length)
  for (;;) {
    const [byte] = randomBytes(1)
    if (byte < limit) return BASE58_ALPHABET[byte % BASE58_ALPHABET.length]
  }
}

export function generateMiniKey(): string {
  for (;;) {
    let candidate = 'S'
    for (let i = 1; i < MINI_KEY_LENGTH; i++) candidate += randomBase58Char()
    if (validateMiniKey(candidate).valid) return candidate
  }
}
