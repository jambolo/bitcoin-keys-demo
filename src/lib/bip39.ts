// BIP-39 mnemonic seed phrases
import * as scureBip39 from '@scure/bip39'
import { wordlist } from '@scure/bip39/wordlists/english.js'
import { pbkdf2Async } from '@noble/hashes/pbkdf2.js'
import { sha512 } from '@noble/hashes/sha2.js'
import { bytesToHex, utf8ToBytes } from './hash'

export const WORDLIST = wordlist
export const VALID_WORD_COUNTS = [12, 15, 18, 21, 24] as const

// NFKD, lowercase, single spaces
export function normalizeMnemonic(mnemonic: string): string {
  return mnemonic.normalize('NFKD').toLowerCase().trim().split(/\s+/).filter(Boolean).join(' ')
}

export function strengthForWordCount(wordCount: number): number {
  if (!(VALID_WORD_COUNTS as readonly number[]).includes(wordCount)) throw new Error(`Invalid word count ${wordCount}`)
  return (wordCount / 3) * 32
}

export function generateMnemonic(wordCount: number = 12): string {
  return scureBip39.generateMnemonic(wordlist, strengthForWordCount(wordCount))
}

export function validateMnemonic(mnemonic: string): boolean {
  return scureBip39.validateMnemonic(normalizeMnemonic(mnemonic), wordlist)
}

export function mnemonicToEntropy(mnemonic: string): string {
  return bytesToHex(scureBip39.mnemonicToEntropy(normalizeMnemonic(mnemonic), wordlist))
}

// PBKDF2-HMAC-SHA512, 2048 iterations, salt "mnemonic" + passphrase. Any text is accepted, as in BIP-39.
export async function mnemonicToSeed(mnemonic: string, passphrase: string = ''): Promise<Uint8Array> {
  const password = utf8ToBytes(normalizeMnemonic(mnemonic))
  const salt = utf8ToBytes('mnemonic' + passphrase.normalize('NFKD'))
  return pbkdf2Async(sha512, password, salt, { c: 2048, dkLen: 64 })
}

export interface MnemonicAnalysis {
  valid: boolean
  error?: string
  wordCount: number
  unknownWords: string[]
  entropyBits?: number
  checksumBits?: number
  entropy?: string
  securityLevel?: string
}

const SECURITY_LEVELS: Record<number, string> = {
  12: 'Standard (128-bit)',
  15: 'Medium (160-bit)',
  18: 'High (192-bit)',
  21: 'Very high (224-bit)',
  24: 'Maximum (256-bit)',
}

export function analyzeMnemonic(mnemonic: string): MnemonicAnalysis {
  const normalized = normalizeMnemonic(mnemonic)
  const words = normalized ? normalized.split(' ') : []
  const wordCount = words.length
  const unknownWords = words.filter((word) => !wordlist.includes(word))

  if (wordCount === 0) return { valid: false, error: 'Empty input', wordCount, unknownWords }

  const validCount = (VALID_WORD_COUNTS as readonly number[]).includes(wordCount)
  const totalBits = wordCount * 11
  const counts = validCount
    ? { entropyBits: (totalBits * 32) / 33, checksumBits: totalBits / 33, securityLevel: SECURITY_LEVELS[wordCount] }
    : {}

  if (!validCount) {
    return { valid: false, error: `Invalid word count: ${wordCount}. Must be 12, 15, 18, 21, or 24 words.`, wordCount, unknownWords }
  }
  if (unknownWords.length > 0) {
    return { valid: false, error: `Not in the BIP-39 English wordlist: ${unknownWords.join(', ')}`, wordCount, unknownWords, ...counts }
  }
  if (!scureBip39.validateMnemonic(normalized, wordlist)) {
    return { valid: false, error: 'Checksum mismatch: the last word does not match the entropy', wordCount, unknownWords, ...counts }
  }
  return { valid: true, wordCount, unknownWords, entropy: mnemonicToEntropy(normalized), ...counts }
}
