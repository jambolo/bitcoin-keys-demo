// Native SegWit addresses (BIP-173 bech32 for v0, BIP-350 bech32m for v1+)
import { bech32, bech32m } from '@scure/base'

export type Network = 'mainnet' | 'testnet'

export const SEGWIT_HRP: Record<Network, string> = { mainnet: 'bc', testnet: 'tb' }

export interface SegwitAddress {
  network: Network
  hrp: string
  version: number
  program: Uint8Array
  encoding: 'bech32' | 'bech32m'
}

function checkProgram(version: number, program: Uint8Array): void {
  if (!Number.isInteger(version) || version < 0 || version > 16) throw new Error(`Invalid witness version ${version}`)
  if (program.length < 2 || program.length > 40) throw new Error(`Invalid witness program length (${program.length} bytes)`)
  if (version === 0 && program.length !== 20 && program.length !== 32) {
    throw new Error(`Invalid witness program length for version 0 (${program.length} bytes; must be 20 or 32)`)
  }
}

export function encodeSegwitAddress(network: Network, version: number, program: Uint8Array): string {
  checkProgram(version, program)
  const words = [version, ...bech32.toWords(program)]
  return (version === 0 ? bech32 : bech32m).encode(SEGWIT_HRP[network], words)
}

// Decodes and fully validates a SegWit address; throws with a reason if invalid
export function decodeSegwitAddress(address: string): SegwitAddress {
  if (address !== address.toLowerCase() && address !== address.toUpperCase()) throw new Error('Mixed case')

  const asBech32 = bech32.decodeUnsafe(address)
  const asBech32m = asBech32 ? undefined : bech32m.decodeUnsafe(address)
  const decoded = asBech32 ?? asBech32m
  if (!decoded) throw new Error('Invalid bech32/bech32m checksum or format')
  const encoding = asBech32 ? 'bech32' : 'bech32m'

  const hrp = decoded.prefix.toLowerCase()
  const network = (Object.keys(SEGWIT_HRP) as Network[]).find((n) => SEGWIT_HRP[n] === hrp)
  if (!network) throw new Error(`Unknown human-readable part "${hrp}"`)
  if (decoded.words.length === 0) throw new Error('Empty data section')

  const version = decoded.words[0]
  if (version > 16) throw new Error(`Invalid witness version ${version}`)
  if (version === 0 && encoding !== 'bech32') throw new Error('Invalid checksum: version 0 requires bech32')
  if (version !== 0 && encoding !== 'bech32m') throw new Error(`Invalid checksum: version ${version} requires bech32m`)

  const program = bech32.fromWordsUnsafe(decoded.words.slice(1))
  if (!program) throw new Error('Invalid padding in witness program')
  checkProgram(version, program)

  return { network, hrp, version, program, encoding }
}
