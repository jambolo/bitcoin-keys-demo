// @vitest-environment node
import { describe, expect, it } from 'vitest'
import { decodeSegwitAddress, encodeSegwitAddress } from './segwit'
import { bytesToHex, hexToBytes } from './hash'

// BIP-350 "valid segwit addresses" with their scriptPubKeys
const VALID: [string, string][] = [
  ['BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4', '0014751e76e8199196d454941c45d1b3a323f1433bd6'],
  ['tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7', '00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262'],
  [
    'bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y',
    '5128751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c45d1b3a323f1433bd6',
  ],
  ['BC1SW50QGDZ25J', '6002751e'],
  ['bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs', '5210751e76e8199196d454941c45d1b3a323'],
  ['tb1qqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesrxh6hy', '0020000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433'],
  ['tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c', '5120000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433'],
  ['bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0', '512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'],
]

// BIP-350 "invalid segwit addresses"
const INVALID: [string, string][] = [
  ['tc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq5zuyut', 'invalid human-readable part'],
  ['bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd', 'bech32 instead of bech32m'],
  ['tb1z0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqglt7rf', 'bech32 instead of bech32m'],
  ['BC1S0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ54WELL', 'bech32 instead of bech32m'],
  ['bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh', 'bech32m instead of bech32'],
  ['tb1q0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq24jc47', 'bech32m instead of bech32'],
  ['bc1p38j9r5y49hruaue7wxjce0updqjuyyx0kh56v8s25huc6995vvpql3jow4', 'invalid character in checksum'],
  ['BC130XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ7ZWS8R', 'invalid witness version'],
  ['bc1pw5dgrnzv', 'program length 1 byte'],
  ['bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v8n0nx0muaewav253zgeav', 'program length 41 bytes'],
  ['BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P', 'invalid v0 program length'],
  ['tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq47Zagq', 'mixed case'],
  ['bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v07qwwzcrf', 'more than 4 bits of zero padding'],
  ['tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vpggkg4j', 'non-zero padding'],
  ['bc1gmk9yu', 'empty data section'],
]

function scriptPubKey(version: number, program: Uint8Array): string {
  const opcode = version === 0 ? 0 : 0x50 + version
  return bytesToHex(new Uint8Array([opcode, program.length, ...program]))
}

describe('decodeSegwitAddress', () => {
  it.each(VALID)('decodes %s', (address, script) => {
    const decoded = decodeSegwitAddress(address)
    expect(scriptPubKey(decoded.version, decoded.program)).toBe(script)
    expect(decoded.encoding).toBe(decoded.version === 0 ? 'bech32' : 'bech32m')
    expect(decoded.network).toBe(address.toLowerCase().startsWith('bc') ? 'mainnet' : 'testnet')
  })

  it.each(INVALID)('rejects %s (%s)', (address) => {
    expect(() => decodeSegwitAddress(address)).toThrow()
  })

  it('explains mixed case and wrong checksum variants', () => {
    expect(() => decodeSegwitAddress('tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq47Zagq')).toThrow('Mixed case')
    expect(() => decodeSegwitAddress('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh')).toThrow(/requires bech32/)
    expect(() => decodeSegwitAddress('bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd')).toThrow(/requires bech32m/)
  })
})

describe('encodeSegwitAddress', () => {
  it.each(VALID)('re-encodes %s', (address) => {
    const { network, version, program } = decodeSegwitAddress(address)
    expect(encodeSegwitAddress(network, version, program)).toBe(address.toLowerCase())
  })

  it('rejects invalid programs', () => {
    expect(() => encodeSegwitAddress('mainnet', 0, new Uint8Array(21))).toThrow(/version 0/)
    expect(() => encodeSegwitAddress('mainnet', 1, new Uint8Array(1))).toThrow(/length/)
    expect(() => encodeSegwitAddress('mainnet', 17, new Uint8Array(32))).toThrow(/version/)
  })

  it('uses bech32m for Taproot', () => {
    const program = hexToBytes('79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798')
    expect(encodeSegwitAddress('mainnet', 1, program)).toBe('bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0')
  })
})
