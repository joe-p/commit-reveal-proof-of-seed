import { assert, BigUint, biguint, Bytes, bytes, Global, LogicSig, logicsig, op, Txn, TransactionType, uint64 } from '@algorandfoundation/algorand-typescript'
import { BASE_POINT, L, padTo, reverseBytes } from './seed-reveal.algo'

/** Message signed by the synthetic signature (domain separated from the non-BIP32 logicsig) */
const MESSAGE = Bytes('proof-of-seed/bip32')

/** Derivation types, identified by `g`: the number of most-significant bits zeroed from each derived zL */
const KHOVRATOVICH: uint64 = 32
const PEIKERT: uint64 = 9

/** zL masks (little-endian) that zero the top `g` bits */
const KHOVRATOVICH_MASK = Bytes.fromHex('ffffffffffffffffffffffffffffffffffffffffffffffffffffffff00000000')
const PEIKERT_MASK = Bytes.fromHex('ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f00')

/** HMAC-SHA512 pads (block size 128). Keys are 32-byte chain codes, so the padded key is (cc ^ pad) || pad*3 */
const IPAD_32 = Bytes.fromHex('3636363636363636363636363636363636363636363636363636363636363636')
const OPAD_32 = Bytes.fromHex('5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c5c')

/** HMAC-SHA512 with a 32-byte key */
function hmacSha512(key: bytes, msg: bytes): bytes {
  const ipad96 = IPAD_32.concat(IPAD_32).concat(IPAD_32)
  const opad96 = OPAD_32.concat(OPAD_32).concat(OPAD_32)
  const inner = op.sha512(key.bitwiseXor(IPAD_32).concat(ipad96).concat(msg))
  return op.sha512(key.bitwiseXor(OPAD_32).concat(opad96).concat(inner))
}

/** Interprets little-endian bytes as an integer */
function le(b: bytes): biguint {
  return BigUint(reverseBytes(b))
}

/** Encodes the low 256 bits of an integer (< 2^512) as 32 bytes little-endian */
function toLe32(n: biguint): bytes {
  return reverseBytes(padTo(Bytes(n), 64).slice(32, 64))
}

/** Whether `a` is the public key of scalar `k` (kL*B, no clamping), checked with a synthetic signature: R = B and
 * S = (1 + h*k) mod L with h = SHA512(R || A || M) mod L. ed25519verify_bare checks S*B == R + h*A, which reduces to
 * h*(k*B - A) == 0. Since A is caller-supplied it may have a small-order component T, so strictly this proves that
 * the prime-order part of A is k*B (and h*T == 0). BIP32-Ed25519 keys never have T != 0. See NonBip32SeedReveal */
function isPublicKey(k: biguint, a: bytes): boolean {
  const h: biguint = le(op.sha512(BASE_POINT.concat(a).concat(MESSAGE))) % L
  const s: biguint = (h * k + BigUint(1)) % L
  return op.ed25519verifyBare(MESSAGE, BASE_POINT.concat(toLe32(s)), a)
}

/**
 * Note length: g (1) || coin_type_node (96) || ed_key (32) || account' (4) || change (4) || A (32) || index (4) ||
 * A (32)
 */
const NOTE_LENGTH: uint64 = 205

/**
 * Proves that a revealed BIP32-Ed25519 extended private key `coin_type_node = kL || kR || cc` derives a given
 * ed25519 public key through exactly the standard address path below the coin-type node:
 * account' / change / index (one hardened step, then two soft steps).
 *
 * Each step i (uint32 little-endian) computes, depending on whether it is hardened (i >= 2^31) or soft:
 *   - hardened: data = kL || kR || i,  Z = HMAC-SHA512(cc, 0x00 || data),  cc' = HMAC-SHA512(cc, 0x01 || data)[32:64]
 *   - soft:     data = A || i,          Z = HMAC-SHA512(cc, 0x02 || data),  cc' = HMAC-SHA512(cc, 0x03 || data)[32:64]
 *     where A = kL*B is the current node's public key. The AVM can't compute A, so it is supplied as a witness and
 *     checked with isPublicKey.
 *   - then zL = Z[0:32] with its top g bits zeroed, zR = Z[32:64],
 *     kL' = kL + 8*zL (must be < 2^255),  kR' = (kR + zR) mod 2^256   (little-endian integers)
 *
 * The final public key is kL*B (no clamping: derived scalars are used as-is), checked with isPublicKey.
 *
 * Transaction layout:
 *   - Note: g (1 byte: 32 = Khovratovich, 9 = Peikert) || coin_type_node (96) || ed_key (32) || path, where path is
 *     account' (4) || change (4) || A_account (32) || index (4) || A_change (32). Indices are uint32 little-endian,
 *     account' must be hardened and change and index must be soft. Each soft index is followed by the public key of
 *     the node it is derived from.
 *   - Must be a 0 ALGO, 0 fee payment from the logicsig to itself with no close or rekey.
 *
 * Why the path must start with a hardened step: a node is arbitrary bytes chosen by whoever committed to it, and the
 * threat this protocol defends against is an attacker who can compute discrete logs.
 *   - With an empty path, the attacker could take any victim address V = x*B, commit to the node kL = x, and claim V.
 *   - With only soft steps, the derived key depends only on kL and cc (kR never feeds into a soft step or the final
 *     public key). An attacker who learns a victim's xpub (public key + chain code, e.g. exported to a watch-only
 *     wallet) gets kL by a discrete log and cc from the xpub, so a node (kL, any kR, cc) reproduces the victim's whole
 *     soft subtree.
 * A hardened step hashes kL || kR, and kR is revealed by neither a discrete log nor an xpub. After it, the claimed key
 * can't be steered to a chosen x or replayed from public data. The HMAC acts as the one-way step that SHA512(seed)
 * provides in the non-BIP32 logicsig.
 *
 * Why the path shape is fixed: once a node N is revealed, anyone can derive and commit to its children. With a fixed
 * shape, a node derived from N can only claim addresses at N / x / account' / change / index, which no standard wallet
 * uses. So in practice only the coin-type node m/44'/283' can claim a standard address
 * m/44'/283'/account'/change/index.
 */
@logicsig({ avmVersion: 13 })
export class Bip32NodeReveal extends LogicSig {
  program(): boolean {
    // Safety: this account should only ever be used as a stateless verifier
    assert(Txn.typeEnum === TransactionType.Payment, 'must be payment')
    assert(Txn.receiver === Txn.sender, 'must pay self')
    assert(Txn.amount === 0, 'amount must be 0')
    assert(Txn.fee === 0, 'fee must be 0')
    assert(Txn.closeRemainderTo === Global.zeroAddress, 'no close')
    assert(Txn.rekeyTo === Global.zeroAddress, 'no rekey')

    const note = Txn.note
    assert(
      note.length === NOTE_LENGTH,
      "note must be g || coin_type_node || ed_key || account' || change || A || index || A",
    )

    const g = op.getByte(note, 0)
    assert(g === KHOVRATOVICH || g === PEIKERT, 'unknown derivation type')
    const mask = g === KHOVRATOVICH ? KHOVRATOVICH_MASK : PEIKERT_MASK

    // Little-endian bytes (for HMAC input) and integers (for arithmetic) of the current node
    let kL = note.slice(1, 33)
    let kR = note.slice(33, 65)
    let cc = note.slice(65, 97)
    let kLInt = le(kL)
    let kRInt = le(kR)
    const edKey = note.slice(97, 129)

    // Steps: account' (hardened), change (soft), index (soft)
    let offset: uint64 = 129
    for (let step: uint64 = 0; step < 3; step++) {
      const index = note.slice(offset, offset + 4)
      offset += 4
      const hardened = (op.getByte(index, 3) & 0x80) !== 0

      let zTag = Bytes.fromHex('00')
      let ccTag = Bytes.fromHex('01')
      let data = kL.concat(kR).concat(index)
      if (step === 0) {
        assert(hardened, 'account index must be hardened')
      } else {
        assert(!hardened, 'change and address indices must be soft')
        // Soft: HMAC over the current public key, supplied as a witness
        const pub = note.slice(offset, offset + 32)
        offset += 32
        assert(isPublicKey(kLInt, pub), 'wrong public key witness')
        zTag = Bytes.fromHex('02')
        ccTag = Bytes.fromHex('03')
        data = pub.concat(index)
      }

      const z = hmacSha512(cc, zTag.concat(data))
      cc = hmacSha512(cc, ccTag.concat(data)).slice(32, 64)

      // kRInt is never reduced: only its low 256 bits (kR) matter, and it grows by at most 1 bit per step
      kLInt = kLInt + le(z.slice(0, 32).bitwiseAnd(mask)) * BigUint(8)
      kRInt = kRInt + le(z.slice(32, 64))
      kL = toLe32(kLInt)
      kR = toLe32(kRInt)

      // The reference implementation refuses to derive a child with kL >= 2^255
      assert(Bytes(kLInt).length <= 32 && (op.getByte(kL, 31) & 0x80) === 0, 'kL overflow')
    }

    return isPublicKey(kLInt, edKey)
  }
}
