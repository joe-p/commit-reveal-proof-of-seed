/**
 * Minimal BIP32-Ed25519 (ARC-52) reference for private child derivation, mirroring @algorandfoundation/xhd-wallet-api
 * (bip32-ed25519.ts: fromSeed, deriveChildNodePrivate).
 */
import { createHash, createHmac, randomBytes } from 'node:crypto'
import * as ed from '@noble/ed25519'

export const KHOVRATOVICH = 32
export const PEIKERT = 9
export type DerivationType = typeof KHOVRATOVICH | typeof PEIKERT

export const harden = (i: number) => i + 0x80000000

const L = 2n ** 252n + 27742317777372353535851937790883648493n
const leToInt = (b: Uint8Array) => BigInt('0x' + (Buffer.from(b).reverse().toString('hex') || '0'))
const intToLe32 = (n: bigint) => Buffer.from(n.toString(16).padStart(64, '0'), 'hex').reverse()

/** Extended root key kL || kR || cc from a 32-byte seed */
export function fromSeed(seed: Uint8Array): Uint8Array {
  let k = createHash('sha512').update(seed).digest()
  while ((k[31] & 0b0010_0000) !== 0) k = createHmac('sha512', k.subarray(0, 32)).update(k.subarray(32, 64)).digest()
  k[0] &= 0b1111_1000
  k[31] &= 0b0111_1111
  k[31] |= 0b0100_0000
  const c = createHash('sha256').update(Buffer.concat([Buffer.from([0x01]), seed])).digest()
  return Buffer.concat([k, c])
}

export const isHardened = (index: number) => index >= 0x80000000

/** Child of an extended private key (hardened: HMAC over kL || kR, soft: HMAC over the public key) */
export function deriveChild(node: Uint8Array, index: number, g: DerivationType): Uint8Array {
  const kL = node.subarray(0, 32)
  const kR = node.subarray(32, 64)
  const cc = node.subarray(64, 96)
  const idx = Buffer.alloc(4)
  idx.writeUInt32LE(index)
  const [zTag, ccTag, data] = isHardened(index)
    ? [0x00, 0x01, Buffer.concat([kL, kR, idx])]
    : [0x02, 0x03, Buffer.concat([publicKey(node), idx])]
  const z = createHmac('sha512', cc).update(Buffer.concat([Buffer.from([zTag]), data])).digest()
  const childCc = createHmac('sha512', cc).update(Buffer.concat([Buffer.from([ccTag]), data])).digest().subarray(32, 64)
  const zL = leToInt(z.subarray(0, 32)) & ((1n << BigInt(256 - g)) - 1n)
  const childKl = leToInt(kL) + 8n * zL
  if (childKl >= 2n ** 255n) throw new Error('kL overflow')
  const childKr = (leToInt(kR) + leToInt(z.subarray(32, 64))) % 2n ** 256n
  return Buffer.concat([intToLe32(childKl), intToLe32(childKr), childCc])
}

export const derivePath = (node: Uint8Array, path: number[], g: DerivationType) =>
  path.reduce((n, i) => deriveChild(n, i, g), node)

/** ed25519 public key of an extended private key: kL*B with no clamping */
export const publicKey = (node: Uint8Array) => ed.Point.BASE.multiply(leToInt(node.subarray(0, 32)) % L).toBytes()

export const randomRoot = () => fromSeed(randomBytes(32))

/**
 * Path encoding used by the HdNodeReveal note, given the node the path starts from: per index, uint32 little-endian,
 * followed for soft indices by the parent's public key (which the logicsig can't compute, so it verifies a witness)
 */
export function encodePath(node: Uint8Array, path: number[], g: DerivationType): Uint8Array {
  const parts: Uint8Array[] = []
  for (const index of path) {
    const idx = Buffer.alloc(4)
    idx.writeUInt32LE(index)
    parts.push(idx)
    if (!isHardened(index)) parts.push(publicKey(node))
    node = deriveChild(node, index, g)
  }
  return Buffer.concat(parts)
}
