// @vitest-environment node
import { describe, expect, it } from 'vitest'
import { taprootOutputKey, taprootTweak } from './taproot'
import { bytesToHex, concatBytes, hexToBytes, taggedHash } from './hash'

// BIP-86 test vectors (internal key → output key)
const VECTORS = [
  ['cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115', 'a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c'],
  ['83dfe85a3151d2517290da461fe2815591ef69f2b18a2ce63f01697a8b313145', 'a82f29944d65b86ae6b5e5cc75e294ead6c59391a1edc5e016e3498c67fc7bbb'],
  ['399f1b2f4393f29a18c937859c5dd8a77350103157eb880f02e8c08214277cef', '882d74e5d0572d5a816cef0041a96b6c1de832f6f9676d9605c44d5e9a97d3dc'],
]

describe('taprootTweak', () => {
  it.each(VECTORS)('tweaks internal key %s', (internalKey, outputKey) => {
    const result = taprootTweak('02' + internalKey)
    expect(result.internalKey).toBe(internalKey)
    expect(result.outputKey).toBe(outputKey)
    expect(result.tweak).toBe(bytesToHex(taggedHash('TapTweak', hexToBytes(internalKey))))
  })

  it('uses only the x-coordinate of the internal key', () => {
    const [internalKey, outputKey] = VECTORS[0]
    expect(taprootTweak('03' + internalKey).outputKey).toBe(outputKey)
  })

  it('accepts uncompressed keys', () => {
    const G = '0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8'
    expect(taprootTweak(G).outputKey).toBe(taprootTweak('02' + G.slice(2, 66)).outputKey)
  })

  it('reports the output key parity', () => {
    expect(['even', 'odd']).toContain(taprootTweak('02' + VECTORS[0][0]).outputKeyParity)
  })
})

describe('taprootOutputKey', () => {
  it('returns the 32-byte output key', () => {
    const [internalKey, outputKey] = VECTORS[1]
    expect(bytesToHex(taprootOutputKey(bytesToHex(concatBytes(new Uint8Array([2]), hexToBytes(internalKey)))))).toBe(outputKey)
  })
})
