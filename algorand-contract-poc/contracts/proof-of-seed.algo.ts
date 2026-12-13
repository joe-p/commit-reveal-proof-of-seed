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

/** A commitment's reveal window */
type Commit = {
  /** First round the commitment can be revealed */
  revealRound: uint64
  /** First round the commitment can no longer be revealed; rotation/registration happens on expirationRound + 1 */
  expirationRound: uint64
}

/** A pending valid reveal for an ed25519 key or BIP32 node, keyed by commitment */
type Reveal = {
  /** ed_key (non-BIP32) or node_id = sha256(g || coin_type_node) (BIP32) */
  target: bytes<32>
  /** Expiration round of the matching commitment; can be rotated/registered on expirationRound + 1 */
  expirationRound: uint64
  /** Post-quantum key the ed25519 key or node will be rotated/registered to */
  pqKey: bytes
}

/** Reveal summary returned by getReveal / getBip32Reveal */
type RevealInfo = {
  target: bytes<32>
  expirationRound: uint64
  /** sha256(pq_key) */
  pqKeyHash: bytes<32>
}

/**
 * Tracks proof-of-seed commits, reveals, and rotations. In practice this would be part of the protocol itself.
 *
 * Commits are accepted at any round. Both revealDelay (D) and revealWindow (W) are fixed positive values at creation.
 * A commitment made at round C gets its own reveal round R = C + D and expiration round E = R + W:
 *   - at C:           commit H(domain || seed || ed_key || pq_key)  or  H(domain || g || coin_type_node || pq_key)
 *   - R <= round < E: reveal seed (verified by the NonBip32SeedReveal logicsig) or coin_type_node, stored per
 *                     commitment so reveals never interfere with one another
 *   - at E + 1:       rotate the ed_key (or register the BIP32 node) to pq_key if not already rotated/registered.
 *                     Once a BIP32 node is registered, any address proven (by the Bip32NodeReveal logicsig) to be
 *                     under the node can be rotated to it.
 *
 * Because D > 0, anyone who commits after seeing a seed in a reveal gets a strictly later C and therefore a strictly
 * later E + 1. On the honest commitment's E + 1, the rotation/registration is written first, so any later commitment's
 * attempt on its own E + 1 is rejected because the key or node already exists.
 */
export class ProofOfSeed extends Contract {
  /** Rounds from a commitment to its reveal round R (must be > 0) */
  revealDelay = GlobalState<uint64>({ key: 'D' })

  /** Rounds from a commitment's reveal round R to its expiration round E (must be > 0) */
  revealWindow = GlobalState<uint64>({ key: 'W' })

  /** commitment => its reveal window */
  commits = BoxMap<bytes<32>, Commit>({ keyPrefix: 'c' })

  /** commitment => pending valid non-BIP32 reveal */
  reveals = BoxMap<bytes<32>, Reveal>({ keyPrefix: 'r' })

  /** ed_key => final pq_key (written on round E + 1) */
  rotations = BoxMap<bytes<32>, bytes>({ keyPrefix: 'k' })

  /** commitment => pending valid BIP32 reveal */
  bip32Reveals = BoxMap<bytes<32>, Reveal>({ keyPrefix: 'n' })

  /** node id = sha256(g || coin_type_node) => final pq_key (written on round E + 1) */
  bip32Nodes = BoxMap<bytes<32>, bytes>({ keyPrefix: 'b' })

  /** ed_key => id of the registered node it was proven to be under */
  bip32Rotations = BoxMap<bytes<32>, bytes<32>>({ keyPrefix: 'a' })

  @abimethod({ onCreate: 'require' })
  create(revealDelay: uint64, revealWindow: uint64): void {
    assert(revealDelay > 0, 'reveal delay must be positive')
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
   * @returns the commitment's reveal window
   */
  commit(mbrPayment: gtxn.PaymentTxn, commitment: bytes<32>): Commit {
    assert(!this.commits(commitment).exists, 'already committed')

    const revealRound: uint64 = Global.round + this.revealDelay.value
    const entry: Commit = { revealRound, expirationRound: revealRound + this.revealWindow.value }

    const mbrBefore = Global.currentApplicationAddress.minBalance
    this.commits(commitment).value = clone(entry)
    this.checkMbrPayment(mbrPayment, mbrBefore)
    return entry
  }

  /**
   * Reveal the seed for an ed25519 key. Must be grouped with a NonBip32SeedReveal logicsig transaction whose note is
   * seed || ed_key, which proves that seed derives ed_key.
   *
   * Stored per commitment; the actual rotation is written by calling `rotate` on round E + 1.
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
    this.storeReveal(this.reveals(commitment), commitment, edKey, pqKey, mbrPayment)
  }

  /**
   * Finalize a revealed non-BIP32 commitment on round E + 1, rotating ed_key to its pq_key if ed_key has not already
   * been rotated.
   *
   * @param commitment the commitment that was previously revealed
   */
  rotate(commitment: bytes<32>): void {
    assert(this.reveals(commitment).exists, 'commitment not revealed')
    const reveal = clone(this.reveals(commitment).value)
    const target = reveal.target
    const pqKey = reveal.pqKey
    assert(Global.round === reveal.expirationRound + 1, 'can only rotate on round E+1')
    assert(!this.rotations(target).exists && !this.bip32Rotations(target).exists, 'key already rotated')

    this.reveals(commitment).delete()
    this.rotations(target).value = pqKey
  }

  /**
   * Reveal the BIP32-Ed25519 extended private key at m/44'/283', coin_type_node = kL || kR || cc. On round E + 1,
   * calling `registerBip32` registers the node to pq_key, which can then rotate any address proven to be derived from
   * the node via account' / change / index.
   *
   * No proof is needed here: the commitment binds (g, coin_type_node, pq_key), and a node only gains rights over
   * addresses later proven (with the Bip32NodeReveal logicsig) to be beneath it.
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
    this.storeReveal(this.bip32Reveals(commitment), commitment, op.sha256(node), pqKey, mbrPayment)
  }

  /**
   * Finalize a revealed BIP32 commitment on round E + 1, registering the node to its pq_key if the node has not already
   * been registered.
   *
   * @param commitment the BIP32 commitment that was previously revealed
   */
  registerBip32(commitment: bytes<32>): void {
    assert(this.bip32Reveals(commitment).exists, 'commitment not revealed')
    const reveal = clone(this.bip32Reveals(commitment).value)
    const target = reveal.target
    const pqKey = reveal.pqKey
    assert(Global.round === reveal.expirationRound + 1, 'can only register on round E+1')
    assert(!this.bip32Nodes(target).exists, 'node already registered')

    this.bip32Reveals(commitment).delete()
    this.bip32Nodes(target).value = pqKey
  }

  /**
   * Rotate an ed25519 key under a registered BIP32 node. Must be grouped with a Bip32NodeReveal logicsig transaction whose
   * note is g || coin_type_node || ed_key || path, which proves ed_key is derived from coin_type_node via
   * account' / change / index. Anyone may submit this: the node is public after its reveal and the proof is the authority.
   *
   * Only available once the node has been registered (via `registerBip32` on round E + 1).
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

    assert(this.bip32Nodes(nodeId).exists, 'node not registered')
    assert(!this.rotations(edKey).exists && !this.bip32Rotations(edKey).exists, 'key already rotated')

    const mbrBefore = Global.currentApplicationAddress.minBalance
    this.bip32Rotations(edKey).value = nodeId
    this.checkMbrPayment(mbrPayment, mbrBefore)
  }

  /*
   * PQ keys (e.g. 1793-byte Falcon-1024 keys) don't fit in the 1024-byte ABI return log, so the getters return
   * sha256(pq_key). The full key can be read off-chain from the `k || ed_key` or `b || node_id` box.
   */

  /** sha256 of the pq_key that ed_key was rotated to (via non-BIP32 rotation or BIP32 node rotation) */
  @abimethod({ readonly: true })
  getRotatedKeyHash(edKey: bytes<32>): bytes<32> {
    if (this.rotations(edKey).exists) {
      return op.sha256(this.rotations(edKey).value)
    }
    assert(this.bip32Rotations(edKey).exists, 'no rotation for key')
    return op.sha256(this.bip32Nodes(this.bip32Rotations(edKey).value).value)
  }

  /** Pending non-BIP32 reveal for a commitment */
  @abimethod({ readonly: true })
  getReveal(commitment: bytes<32>): RevealInfo {
    assert(this.reveals(commitment).exists, 'no reveal for commitment')
    const reveal = clone(this.reveals(commitment).value)
    return {
      target: reveal.target,
      expirationRound: reveal.expirationRound,
      pqKeyHash: op.sha256(reveal.pqKey),
    }
  }

  /** sha256 of the pq_key that the node (id = sha256(g || coin_type_node)) is registered to */
  @abimethod({ readonly: true })
  getNodeKeyHash(nodeId: bytes<32>): bytes<32> {
    assert(this.bip32Nodes(nodeId).exists, 'no registered node')
    return op.sha256(this.bip32Nodes(nodeId).value)
  }

  /** Pending BIP32 reveal for a commitment */
  @abimethod({ readonly: true })
  getBip32Reveal(commitment: bytes<32>): RevealInfo {
    assert(this.bip32Reveals(commitment).exists, 'no reveal for commitment')
    const reveal = clone(this.bip32Reveals(commitment).value)
    return {
      target: reveal.target,
      expirationRound: reveal.expirationRound,
      pqKeyHash: op.sha256(reveal.pqKey),
    }
  }

  /** Checks that the commitment exists, is in its reveal window, and has not already been revealed, then stores it */
  private storeReveal(
    revealBox: Box<Reveal>,
    commitment: bytes<32>,
    target: bytes<32>,
    pqKey: bytes,
    mbrPayment: gtxn.PaymentTxn,
  ): void {
    assert(this.commits(commitment).exists, 'no matching commitment')
    const commit = clone(this.commits(commitment).value)
    assert(Global.round >= commit.revealRound, 'reveal window not open')
    assert(Global.round < commit.expirationRound, 'reveal window closed')
    assert(!revealBox.exists, 'already revealed')

    const mbrBefore = Global.currentApplicationAddress.minBalance
    revealBox.value = { target, expirationRound: commit.expirationRound, pqKey }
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
