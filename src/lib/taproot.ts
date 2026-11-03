// BIP-86 key-path-only Taproot output key (BIP-341 tweak with no script tree)
import { schnorr, secp256k1 } from '@noble/curves/secp256k1.js'
import { bytesToHex, hexToBytes, taggedHash } from './hash'

export interface TaprootTweak {
  internalKey: string
  tweak: string
  outputKey: string
  outputKeyParity: 'even' | 'odd'
}

// Q = lift_x(P) + int(hashTapTweak(P))·G, where P is the x-only internal key
export function taprootTweak(publicKeyHex: string): TaprootTweak {
  const point = secp256k1.Point.fromHex(publicKeyHex.toLowerCase())
  const internalKey = point.toBytes(true).slice(1)
  const P = schnorr.utils.lift_x(BigInt('0x' + bytesToHex(internalKey)))
  const t = taggedHash('TapTweak', internalKey)
  const tScalar = BigInt('0x' + bytesToHex(t))
  if (tScalar >= secp256k1.Point.Fn.ORDER) throw new Error('Tweak exceeds the curve order')
  const Q = P.add(secp256k1.Point.BASE.multiply(tScalar))
  const { x, y } = Q.toAffine()
  return {
    internalKey: bytesToHex(internalKey),
    tweak: bytesToHex(t),
    outputKey: x.toString(16).padStart(64, '0'),
    outputKeyParity: y % 2n === 0n ? 'even' : 'odd',
  }
}

export function taprootOutputKey(publicKeyHex: string): Uint8Array {
  return hexToBytes(taprootTweak(publicKeyHex).outputKey)
}
