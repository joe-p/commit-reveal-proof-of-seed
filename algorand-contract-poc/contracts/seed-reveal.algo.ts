import { assert, logicsig, BigUint, biguint, Bytes, bytes, Global, LogicSig, op, Txn, TransactionType, uint64 } from '@algorandfoundation/algorand-typescript'

/** Order of the ed25519 prime-order subgroup: 2^252 + 27742317777372353535851937790883648493 */
export const L: biguint = BigUint(7237005577332262213973186563042994240857116359379907606001950938285454250989n)

/** Compressed ed25519 base point B (i.e. the public key for scalar 1) */
export const BASE_POINT = Bytes.fromHex('5866666666666666666666666666666666666666666666666666666666666666')

/** Message signed by the synthetic signature. Any constant works; this just provides domain separation. */
const MESSAGE = Bytes('proof-of-seed/non-bip32')

/** Reverses a byte array (used to convert between ed25519 little-endian and AVM big-endian integers) */
export function reverseBytes(b: bytes): bytes {
  let out = Bytes()
  for (let i: uint64 = 0; i < b.length; i++) {
    out = op.extract(b, i, 1).concat(out)
  }
  return out
}

/** Left-pads a big-endian byte array with zeros to `len` bytes */
export function padTo(b: bytes, len: uint64): bytes {
  return op.bzero(len - b.length).concat(b)
}

/**
 * Proves that a 32-byte ed25519 seed derives a given ed25519 public key (RFC 8032 key generation).
 *
 * The AVM has no ed25519 scalar multiplication, so instead the program builds a signature that can only
 * verify if `A == a*B`, where `a` is the clamped secret scalar derived from `seed`:
 *
 *   - Fix the nonce to r = 1, so R = B (the base point)
 *   - h = SHA512(R || A || M) mod L
 *   - S = (1 + h*a) mod L
 *
 * ed25519verify_bare checks S*B == R + h*A, i.e. (1 + h*a)*B == B + h*A, i.e. h*(a*B - A) == 0.
 *
 * A is supplied by the caller, so it isn't necessarily in the prime-order subgroup: write A = A' + T, with A' in the
 * subgroup and T of small order (verification rejects A of small order, but not of mixed order). The two components
 * must vanish separately, so the check holds iff a*B == A' (h != 0 mod L except with negligible probability) and
 * h*T == 0. So it proves that the prime-order part of A is a*B. RFC 8032 key generation never produces a key with
 * T != 0, so the only extra keys a seed holder can claim are torsion variants a*B + T of their own key (when the
 * order of T divides h), which nobody else holds. The nonce being public is irrelevant: the seed is being revealed
 * anyway.
 *
 * Transaction layout:
 *   - Note: seed (32 bytes) || ed_key (32 bytes). Placing the data in the note lets an application in the same
 *     group read exactly what was verified via `gtxn <i> Note` and check that the sender is this logicsig.
 *   - Must be a 0 ALGO, 0 fee payment from the logicsig to itself with no close or rekey, so the logicsig
 *     account can never be drained. Fees must be covered by another transaction in the group.
 */
@logicsig({ avmVersion: 13 })
export class NonBip32SeedReveal extends LogicSig {
  program(): boolean {
    // Safety: this account should only ever be used as a stateless verifier
    assert(Txn.typeEnum === TransactionType.Payment, 'must be payment')
    assert(Txn.receiver === Txn.sender, 'must pay self')
    assert(Txn.amount === 0, 'amount must be 0')
    assert(Txn.fee === 0, 'fee must be 0')
    assert(Txn.closeRemainderTo === Global.zeroAddress, 'no close')
    assert(Txn.rekeyTo === Global.zeroAddress, 'no rekey')

    const note = Txn.note
    assert(note.length === 64, 'note must be seed || ed_key')
    const seed = note.slice(0, 32)
    const edKey = note.slice(32, 64)

    // Secret scalar a = clamp(SHA512(seed)[0:32]) (little-endian), converted to big-endian for AVM math
    let aBE = reverseBytes(op.sha512(seed).slice(0, 32))
    aBE = op.setByte(aBE, 0, (op.getByte(aBE, 0) & 127) | 64) // most significant byte
    aBE = op.setByte(aBE, 31, op.getByte(aBE, 31) & 248) // least significant byte
    const a = BigUint(aBE)

    // h = SHA512(R || A || M) mod L, where the 64-byte digest is a little-endian integer
    const h: biguint = BigUint(reverseBytes(op.sha512(BASE_POINT.concat(edKey).concat(MESSAGE)))) % L

    // S = (1 + h*a) mod L, encoded as 32 bytes little-endian
    const s: biguint = (h * a + BigUint(1)) % L
    const sLE = reverseBytes(padTo(Bytes(s), 32))

    return op.ed25519verifyBare(MESSAGE, BASE_POINT.concat(sLE), edKey)
  }
}
