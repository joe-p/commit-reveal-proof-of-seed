import {
  abimethod,
  assert,
  Box,
  BoxMap,
  Bytes,
  bytes,
  clone,
  compile,
  Contract,
  Global,
  GlobalState,
  gtxn,
  op,
  uint64,
} from '@algorandfoundation/algorand-typescript'
import { Bip32NodeReveal } from './bip32-node-reveal.algo'
import { NonBip32SeedReveal } from './seed-reveal.algo'

/** Domain separator for non-BIP32 commitments */
const NON_BIP32_COMMIT_DOMAIN = Bytes('proof-of-seed/non-bip32/commit')

/** Domain separator for BIP32 commitments */
const BIP32_COMMIT_DOMAIN = Bytes('proof-of-seed/bip32/commit')

/** BIP32-Ed25519 derivation types, identified by the number of bits zeroed from each derived zL (see Bip32NodeReveal) */
const KHOVRATOVICH: uint64 = 32
const PEIKERT: uint64 = 9

/** A commitment's sequence number and its reveal window */
type Commit = {
  /** Sequence number (lower = earlier) */
  index: uint64
  /** First round the commitment can be revealed */
  revealRound: uint64
  /** First round the commitment can no longer be revealed, and its reveal (if it wins) becomes final */
  expirationRound: uint64
}

/** The earliest-committed valid reveal for an ed25519 key or BIP32 node */
type Reveal = {
  /** Sequence number of the matching commitment (lower = earlier) */
  commitIndex: uint64
  /** Expiration round of the matching commitment. Once reached, this reveal can no longer be replaced */
  expirationRound: uint64
  /** Post-quantum key the ed25519 key will be rotated to */
  pqKey: bytes
}

/** Reveal summary returned by getReveal */
type RevealInfo = {
  commitIndex: uint64
  expirationRound: uint64
  /** sha256(pq_key) */
  pqKeyHash: bytes<32>
}

/**
 * Tracks proof-of-seed commits and reveals. In practice this would be part of the protocol itself.
 *
 * Commits are accepted at any round. A commitment made at round C gets its own reveal round R = C + revealDelay and
 * expiration round E = R + revealWindow:
 *   - at C:           commit H(domain || seed || ed_key || pq_key)  or  H(domain || g || coin_type_node || pq_key)
 *   - R <= round < E: reveal seed (verified by the NonBip32SeedReveal logicsig) or coin_type_node
 *   - round >= E:     if it is the earliest-committed valid reveal for its ed_key, the ed_key rotates to its pq_key. If
 *                     it is the earliest-committed valid reveal for its node, the node is registered to its pq_key, and
 *                     any address proven (by the Bip32NodeReveal logicsig) to be under the node can be rotated to it
 *
 * The delays are fixed at creation, so a commitment's E is never earlier than that of any commitment before it. A
 * stored reveal can only be replaced by an earlier commitment, which must be revealed before its own (earlier or equal)
 * E. So once round >= the stored reveal's E, nothing can replace it, and it is final.
 *
 * If an ed_key has both a non-BIP32 reveal and a BIP32 rotation, the one with the earlier commitment wins. (In practice
 * this can't happen: a key is either derived from a seed or from a node, and claiming it the other way requires a
 * SHA512/HMAC preimage.)
 *
 * Anyone who commits after seeing a seed in a reveal gets a later sequence number than the
 * revealed commitment, so cannot beat it. "Earliest-committed" settles which reveal wins when a seed was already known
 * to more than one party. Commitments are
 * ordered by a global counter rather than by round, so two commitments in the same round never tie.
 */
export class ProofOfSeed extends Contract {
  /** Rounds from a commitment to its reveal round R */
  revealDelay = GlobalState<uint64>({ key: 'D' })

  /** Rounds from a commitment's reveal round R to its expiration round E */
  revealWindow = GlobalState<uint64>({ key: 'W' })

  /** Number of commitments made so far; each commitment gets the next value as its sequence number */
  commitCount = GlobalState<uint64>({ key: 'N', initialValue: 0 })

  /** commitment => its sequence number and reveal window */
  commits = BoxMap<bytes<32>, Commit>({ keyPrefix: 'c' })

  /** ed_key => earliest-committed valid reveal */
  reveals = BoxMap<bytes<32>, Reveal>({ keyPrefix: 'r' })

  /** node id = sha256(g || coin_type_node) => earliest-committed valid reveal */
  bip32Reveals = BoxMap<bytes<32>, Reveal>({ keyPrefix: 'n' })

  /** ed_key => id of the earliest-committed registered node it was proven to be under */
  bip32Rotations = BoxMap<bytes<32>, bytes<32>>({ keyPrefix: 'a' })

  @abimethod({ onCreate: 'require' })
  create(revealDelay: uint64, revealWindow: uint64): void {
    assert(revealWindow > 0, 'reveal window must be positive')
    this.revealDelay.value = revealDelay
    this.revealWindow.value = revealWindow
  }

  /**
   * Commit to a non-BIP32 or BIP32 reveal. The commitment is hiding, so it reveals nothing about which key or node is being
   * claimed (or even which kind of commitment it is).
   *
   * @param mbrPayment payment to the app covering the box MBR
   * @param commitment sha256(NON_BIP32_COMMIT_DOMAIN || seed || ed_key || pq_key) or
   *                   sha256(BIP32_COMMIT_DOMAIN || g || coin_type_node || pq_key)
   * @returns the commitment's sequence number and reveal window
   */
  commit(mbrPayment: gtxn.PaymentTxn, commitment: bytes<32>): Commit {
    assert(!this.commits(commitment).exists, 'already committed')

    const index = this.commitCount.value
    this.commitCount.value = index + 1

    const revealRound: uint64 = Global.round + this.revealDelay.value
    const entry: Commit = { index, revealRound, expirationRound: revealRound + this.revealWindow.value }

    const mbrBefore = Global.currentApplicationAddress.minBalance
    this.commits(commitment).value = clone(entry)
    this.checkMbrPayment(mbrPayment, mbrBefore)
    return entry
  }

  /**
   * Reveal the seed for an ed25519 key. Must be grouped with a NonBip32SeedReveal logicsig transaction whose note is
   * seed || ed_key, which proves that seed derives ed_key.
   *
   * If a valid reveal already exists for ed_key, this one replaces it only if its commitment is strictly earlier.
   *
   * @param mbrPayment payment to the app covering any increase in box MBR
   * @param seedReveal the NonBip32SeedReveal logicsig transaction
   * @param pqKey the post-quantum key that was committed to
   */
  reveal(mbrPayment: gtxn.PaymentTxn, seedReveal: gtxn.PaymentTxn, pqKey: bytes): void {
    // The logicsig only approves if note = seed || ed_key and seed derives ed_key
    assert(seedReveal.sender === compile(NonBip32SeedReveal).account, 'must be seed reveal logicsig')
    const seed = seedReveal.note.slice(0, 32)
    const edKey = seedReveal.note.slice(32, 64).toFixed({ length: 32 })

    const commitment = op.sha256(NON_BIP32_COMMIT_DOMAIN.concat(seed).concat(edKey).concat(pqKey))
    this.storeReveal(this.reveals(edKey), commitment, pqKey, mbrPayment)
  }

  /**
   * Reveal the BIP32-Ed25519 extended private key at m/44'/283', coin_type_node = kL || kR || cc. After E,
   * the node is registered to the pq_key, which can then rotate any address proven to be derived from the node via
   * account' / change / index.
   *
   * No proof is needed here: the commitment binds (g, coin_type_node, pq_key), and a node only gains rights over
   * addresses later proven (with the Bip32NodeReveal logicsig) to be beneath it.
   *
   * If a valid reveal already exists for the node, this one replaces it only if its commitment is strictly earlier.
   *
   * @param mbrPayment payment to the app covering any increase in box MBR
   * @param derivationType g: 9 (Peikert) or 32 (Khovratovich)
   * @param coinTypeNode kL || kR || cc
   * @param pqKey the post-quantum key that was committed to
   */
  revealBip32(mbrPayment: gtxn.PaymentTxn, derivationType: uint64, coinTypeNode: bytes<96>, pqKey: bytes): void {
    assert(derivationType === PEIKERT || derivationType === KHOVRATOVICH, 'unknown derivation type')

    const node = op.itob(derivationType).slice(7, 8).concat(coinTypeNode)
    const commitment = op.sha256(BIP32_COMMIT_DOMAIN.concat(node).concat(pqKey))
    this.storeReveal(this.bip32Reveals(op.sha256(node)), commitment, pqKey, mbrPayment)
  }

  /**
   * Rotate an ed25519 key under a registered BIP32 node. Must be grouped with a Bip32NodeReveal logicsig transaction whose
   * note is g || coin_type_node || ed_key || path, which proves ed_key is derived from coin_type_node via
   * account' / change / index. Anyone may submit this: the node is public after its reveal and the proof is the authority.
   *
   * Only available once the node's reveal has reached its expiration round, so the registration is final. If ed_key was
   * already rotated under another node, this one replaces it only if the node's commitment is strictly earlier.
   *
   * @param mbrPayment payment to the app covering any increase in box MBR
   * @param proof the Bip32NodeReveal logicsig transaction
   */
  rotateBip32(mbrPayment: gtxn.PaymentTxn, proof: gtxn.PaymentTxn): void {
    // The logicsig only approves if note = g || coin_type_node || ed_key || path and coin_type_node derives ed_key via
    // path
    assert(proof.sender === compile(Bip32NodeReveal).account, 'must be BIP32 node reveal logicsig')
    const nodeId = op.sha256(proof.note.slice(0, 97))
    const edKey = proof.note.slice(97, 129).toFixed({ length: 32 })

    assert(this.bip32Reveals(nodeId).exists, 'node not revealed')
    assert(Global.round >= this.bip32Reveals(nodeId).value.expirationRound, 'node reveal not final')
    const commitIndex = this.bip32Reveals(nodeId).value.commitIndex

    const mbrBefore = Global.currentApplicationAddress.minBalance
    const existing = this.bip32Rotations(edKey)
    if (existing.exists) {
      assert(commitIndex < this.bip32Reveals(existing.value).value.commitIndex, 'earlier node already rotated key')
    }
    existing.value = nodeId
    this.checkMbrPayment(mbrPayment, mbrBefore)
  }

  /*
   * PQ keys (e.g. 1793-byte Falcon-1024 keys) don't fit in the 1024-byte ABI return log, so the getters return
   * sha256(pq_key). The full key can be read off-chain from the `r || ed_key` box.
   */

  /**
   * sha256 of the pq_key that ed_key rotates to. Only available once the winning reveal has reached its expiration
   * round.
   */
  @abimethod({ readonly: true })
  getRotatedKeyHash(edKey: bytes<32>): bytes<32> {
    // Earliest commitment across the non-BIP32 reveal and the BIP32 rotation (if any)
    let found = false
    let commitIndex: uint64 = 0
    let expirationRound: uint64 = 0
    let pqKeyHash = op.bzero(32).toFixed({ length: 32 })
    if (this.reveals(edKey).exists) {
      const reveal = clone(this.reveals(edKey).value)
      found = true
      commitIndex = reveal.commitIndex
      expirationRound = reveal.expirationRound
      pqKeyHash = op.sha256(reveal.pqKey)
    }
    if (this.bip32Rotations(edKey).exists) {
      const node = clone(this.bip32Reveals(this.bip32Rotations(edKey).value).value)
      if (!found || node.commitIndex < commitIndex) {
        found = true
        expirationRound = node.expirationRound
        pqKeyHash = op.sha256(node.pqKey)
      }
    }
    assert(found, 'no reveal for key')
    assert(Global.round >= expirationRound, 'reveal not final')
    return pqKeyHash
  }

  /** The current earliest-committed valid reveal for ed_key (may still change before its expiration round) */
  @abimethod({ readonly: true })
  getReveal(edKey: bytes<32>): RevealInfo {
    assert(this.reveals(edKey).exists, 'no reveal for key')
    const reveal = clone(this.reveals(edKey).value)
    return {
      commitIndex: reveal.commitIndex,
      expirationRound: reveal.expirationRound,
      pqKeyHash: op.sha256(reveal.pqKey),
    }
  }

  /**
   * sha256 of the pq_key that the node (id = sha256(g || coin_type_node)) is registered to. Only available once the
   * node's reveal has reached its expiration round.
   */
  @abimethod({ readonly: true })
  getNodeKeyHash(nodeId: bytes<32>): bytes<32> {
    assert(this.bip32Reveals(nodeId).exists, 'no reveal for node')
    const reveal = clone(this.bip32Reveals(nodeId).value)
    assert(Global.round >= reveal.expirationRound, 'reveal not final')
    return op.sha256(reveal.pqKey)
  }

  /** The current earliest-committed valid reveal for a node (may still change before its expiration round) */
  @abimethod({ readonly: true })
  getBip32Reveal(nodeId: bytes<32>): RevealInfo {
    assert(this.bip32Reveals(nodeId).exists, 'no reveal for node')
    const reveal = clone(this.bip32Reveals(nodeId).value)
    return {
      commitIndex: reveal.commitIndex,
      expirationRound: reveal.expirationRound,
      pqKeyHash: op.sha256(reveal.pqKey),
    }
  }

  /**
   * Checks that the commitment exists and is in its reveal window, then stores the reveal unless an earlier-committed
   * one already exists
   */
  private storeReveal(existing: Box<Reveal>, commitment: bytes<32>, pqKey: bytes, mbrPayment: gtxn.PaymentTxn): void {
    assert(this.commits(commitment).exists, 'no matching commitment')
    const commit = clone(this.commits(commitment).value)
    assert(Global.round >= commit.revealRound, 'reveal window not open')
    assert(Global.round < commit.expirationRound, 'reveal window closed')

    const mbrBefore = Global.currentApplicationAddress.minBalance
    if (existing.exists) {
      assert(commit.index < existing.value.commitIndex, 'earlier commitment already revealed')
      // Value size may differ (pq_key length), so delete before re-creating
      existing.delete()
    }
    existing.value = { commitIndex: commit.index, expirationRound: commit.expirationRound, pqKey }
    this.checkMbrPayment(mbrPayment, mbrBefore)
  }

  private checkMbrPayment(payment: gtxn.PaymentTxn, mbrBefore: uint64): void {
    assert(payment.receiver === Global.currentApplicationAddress, 'MBR payment must be to app')
    const mbrAfter = Global.currentApplicationAddress.minBalance
    if (mbrAfter > mbrBefore) {
      assert(payment.amount >= mbrAfter - mbrBefore, 'insufficient MBR payment')
    }
  }
}
