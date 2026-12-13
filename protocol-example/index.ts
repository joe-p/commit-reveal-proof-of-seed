import { createHash } from "node:crypto"
import { BIP32DerivationType, fromSeed, harden, KeyContext, XHDWalletAPI } from "@algorandfoundation/xhd-wallet-api"
import * as ed from "@noble/ed25519"
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js"

/** Domain separators, as in ../algorand-contract-poc/contracts/proof-of-seed.algo.ts */
const NON_BIP32_DOMAIN = new TextEncoder().encode("proof-of-seed/non-bip32/commit")
const BIP32_DOMAIN = new TextEncoder().encode("proof-of-seed/bip32/commit")

/** BIP32-Ed25519 derivation type, mapped to the number of zeroed bits in zL (also the byte g) */
const DERIVATION_TYPES = {
  Peikert: BIP32DerivationType.Peikert,
  Khovratovich: BIP32DerivationType.Khovratovich,
} as const
type DerivationType = keyof typeof DERIVATION_TYPES

/** First hardened BIP32 index (2^31) */
const FIRST_HARDENED_INDEX = 0x80000000

/** The wallet API is stateless, so one instance can verify every proof */
const xhd = new XHDWalletAPI()

type PayTransaction = {
  type: "pay"
  /** The ed25519 key that identifies the account. It stays the sender after rotation. */
  sender: Uint8Array
  receiver: Uint8Array
  amount: bigint
  scheme: "ed25519" | "ml-dsa"
  signature: Uint8Array
}

type Transaction =
  | { type: "commit"; commitment: Uint8Array }
  | { type: "reveal"; seed: Uint8Array; edKey: Uint8Array; pqKey: Uint8Array }
  | {
      type: "bip32Reveal"
      derivationType: DerivationType
      coinTypeNode: Uint8Array
      pqKey: Uint8Array
    }
  | {
      type: "bip32Rotate"
      derivationType: DerivationType
      coinTypeNode: Uint8Array
      edKey: Uint8Array
      /** account' / change / index */
      path: number[]
    }
  | PayTransaction

/** A commitment's reveal window: reveals are valid while revealRound <= round < expirationRound */
type Commit = { revealRound: bigint; expirationRound: bigint }

type PendingRotation = { type: "rotation"; edKey: Uint8Array; pqKey: Uint8Array }
type PendingBip32Registration = { type: "bip32Registration"; nodeId: string; pqKey: Uint8Array }
type Pending = PendingRotation | PendingBip32Registration

function sha256(...parts: Uint8Array[]): Uint8Array {
  const hash = createHash("sha256")
  for (const part of parts) hash.update(part)
  return new Uint8Array(hash.digest())
}

const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex")
/** Short key identifier for logs (full PQ keys are thousands of bytes) */
const short = (bytes: Uint8Array) => hex(bytes).slice(0, 12)
const equal = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((byte, i) => byte === b[i])

/** Bytes signed by a pay transaction */
function payMessage(tx: { sender: Uint8Array; receiver: Uint8Array; amount: bigint }): Uint8Array {
  return new TextEncoder().encode(`pay ${hex(tx.sender)} ${hex(tx.receiver)} ${tx.amount}`)
}

/**
 * Minimal in-memory version of the protocol. D = revealDelay and W = revealWindow are fixed at creation.
 *
 * A commitment made at round C has reveal window [C + D, C + D + W) and is finalized on round C + D + W + 1.
 * Pending rotations/registrations are processed automatically at the start of every round, and only the first
 * one for a given key or node is written. That is what makes copying a revealed seed useless: a later commit
 * finalizes strictly later, after the original has already been rotated.
 */
class Ledger {
  round = 0n
  blocks: Transaction[][] = []
  /** Global emergency freeze: once set, only PQ signatures are accepted */
  ed25519Disabled = false

  revealDelay: bigint
  revealWindow: bigint

  /** commitment => reveal window */
  commits = new Map<string, Commit>()
  /** commitment => pending non-BIP32 reveal */
  reveals = new Map<string, { edKey: Uint8Array; pqKey: Uint8Array }>()
  /** edKey => final pqKey */
  rotations = new Map<string, Uint8Array>()
  /** commitment => pending BIP32 reveal */
  bip32Reveals = new Map<string, { nodeId: string; pqKey: Uint8Array }>()
  /** nodeId = sha256(g || coinTypeNode) => final pqKey */
  bip32Nodes = new Map<string, Uint8Array>()
  /** edKey => nodeId it was derived from */
  bip32Rotations = new Map<string, string>()

  /** round at which to finalize => actions to finalize */
  pending = new Map<bigint, Pending[]>()

  constructor(revealDelay: bigint, revealWindow: bigint) {
    if (revealDelay <= 0n || revealWindow <= 0n) {
      throw new Error("revealDelay and revealWindow must be positive")
    }
    this.revealDelay = revealDelay
    this.revealWindow = revealWindow
  }

  /** PQ key that an ed25519 account now authenticates with, if it has been rotated */
  activePqKey(edKey: Uint8Array): Uint8Array | undefined {
    const key = hex(edKey)
    const pqKey = this.rotations.get(key)
    if (pqKey) return pqKey
    const nodeId = this.bip32Rotations.get(key)
    return nodeId ? this.bip32Nodes.get(nodeId) : undefined
  }

  /** Emergency freeze: disable Ed25519 verification from this round on */
  disableEd25519(): void {
    if (this.ed25519Disabled) throw new Error("Ed25519 already disabled")
    this.ed25519Disabled = true
    console.log(`round ${this.round}: Ed25519 disabled`)
  }

  async nextRound(txns: Transaction[]): Promise<void> {
    this.processPending()
    for (const tx of txns) await this.apply(tx)
    this.blocks.push(txns)
    this.round++
  }

  /** Finalize whatever expires on this round. Called at the start of every round. */
  processPending(): void {
    const due = this.pending.get(this.round)
    if (!due) return
    this.pending.delete(this.round)

    for (const action of due) {
      if (action.type === "rotation") {
        const edKey = hex(action.edKey)
        if (this.rotations.has(edKey) || this.bip32Rotations.has(edKey)) {
          console.log(
            `round ${this.round}: pending rotation cleared for edKey ${short(action.edKey)} (already rotated)`,
          )
          continue
        }
        console.log(`round ${this.round}: rotated edKey ${short(action.edKey)} to pqKey ${short(action.pqKey)}`)
        this.rotations.set(edKey, action.pqKey)
      } else if (this.bip32Nodes.has(action.nodeId)) {
        console.log(
          `round ${this.round}: pending registration cleared for node ${action.nodeId.slice(0, 12)} (already registered)`,
        )
      } else {
        console.log(
          `round ${this.round}: registered node ${action.nodeId.slice(0, 12)} to pqKey ${short(action.pqKey)}`,
        )
        this.bip32Nodes.set(action.nodeId, action.pqKey)
      }
    }
  }

  private async apply(tx: Transaction): Promise<void> {
    switch (tx.type) {
      case "commit": {
        const commitment = hex(tx.commitment)
        if (this.commits.has(commitment)) throw new Error("already committed")
        const revealRound = this.round + this.revealDelay
        this.commits.set(commitment, { revealRound, expirationRound: revealRound + this.revealWindow })
        break
      }

      case "reveal": {
        // RFC 8032: edKey must be the public key of the clamped scalar SHA-512(seed).
        if (!equal(await ed.getPublicKeyAsync(tx.seed), tx.edKey)) throw new Error("seed does not derive edKey")
        const commitment = hex(sha256(NON_BIP32_DOMAIN, tx.seed, tx.edKey, tx.pqKey))
        const commit = this.openCommit(commitment)
        if (this.reveals.has(commitment)) throw new Error("already revealed")
        this.reveals.set(commitment, { edKey: tx.edKey, pqKey: tx.pqKey })
        this.schedule(commit.expirationRound + 1n, {
          type: "rotation",
          edKey: tx.edKey,
          pqKey: tx.pqKey,
        })
        break
      }

      case "bip32Reveal": {
        if (tx.coinTypeNode.length !== 96) throw new Error("coinTypeNode must be 96 bytes")
        const node = nodeBytes(tx.derivationType, tx.coinTypeNode)
        const commitment = hex(sha256(BIP32_DOMAIN, node, tx.pqKey))
        const commit = this.openCommit(commitment)
        if (this.bip32Reveals.has(commitment)) throw new Error("already revealed")
        const nodeId = hex(sha256(node))
        this.bip32Reveals.set(commitment, { nodeId, pqKey: tx.pqKey })
        this.schedule(commit.expirationRound + 1n, {
          type: "bip32Registration",
          nodeId,
          pqKey: tx.pqKey,
        })
        break
      }

      case "bip32Rotate": {
        // Only the fixed standard shape is allowed: one hardened step, then two soft steps.
        const [account, change, index] = tx.path
        if (
          tx.path.length !== 3 ||
          account < FIRST_HARDENED_INDEX ||
          change >= FIRST_HARDENED_INDEX ||
          index >= FIRST_HARDENED_INDEX
        ) {
          throw new Error("path must be account'/change/index")
        }

        // Prove that edKey is derived from the revealed node along that path.
        const extendedKey = await xhd.deriveKey(tx.coinTypeNode, tx.path, false, DERIVATION_TYPES[tx.derivationType])
        if (!equal(extendedKey.subarray(0, 32), tx.edKey)) throw new Error("edKey is not derived from node")

        const nodeId = hex(sha256(nodeBytes(tx.derivationType, tx.coinTypeNode)))
        if (!this.bip32Nodes.has(nodeId)) throw new Error("node not registered")
        const edKey = hex(tx.edKey)
        if (this.rotations.has(edKey) || this.bip32Rotations.has(edKey)) {
          throw new Error("key already rotated")
        }
        this.bip32Rotations.set(edKey, nodeId)
        break
      }

      case "pay": {
        const message = payMessage(tx)
        const pqKey = this.activePqKey(tx.sender)

        if (tx.scheme === "ml-dsa") {
          if (!pqKey) throw new Error("account has no PQ key: not rotated")
          if (!ml_dsa65.verify(tx.signature, message, pqKey)) throw new Error("invalid ML-DSA signature")
          console.log(`round ${this.round}: ML-DSA pay accepted from ${short(tx.sender)} (sender unchanged)`)
        } else {
          // The emergency freeze disables Ed25519 globally; rotated accounts also refuse it.
          if (this.ed25519Disabled || pqKey) throw new Error("Ed25519 is disabled")
          if (!(await ed.verifyAsync(tx.signature, message, tx.sender))) throw new Error("invalid Ed25519 signature")
          console.log(`round ${this.round}: Ed25519 pay accepted from ${short(tx.sender)}`)
        }
        break
      }
    }
  }

  private openCommit(commitment: string): Commit {
    const commit = this.commits.get(commitment)
    if (!commit) throw new Error("no matching commitment")
    if (this.round < commit.revealRound) throw new Error("reveal window not open")
    if (this.round >= commit.expirationRound) throw new Error("reveal window closed")
    return commit
  }

  private schedule(round: bigint, action: Pending): void {
    const actions = this.pending.get(round) ?? []
    actions.push(action)
    this.pending.set(round, actions)
  }
}

/** g || coinTypeNode */
function nodeBytes(derivationType: DerivationType, coinTypeNode: Uint8Array): Uint8Array {
  return new Uint8Array([DERIVATION_TYPES[derivationType], ...coinTypeNode])
}

/** Advance to `round` and apply `txns` in it. */
async function at(ledger: Ledger, round: bigint, txns: Transaction[] = []): Promise<void> {
  while (ledger.round < round) await ledger.nextRound([])
  await ledger.nextRound(txns)
}

async function example(): Promise<void> {
  const seed = new Uint8Array(32).fill(1)
  const edKey = await ed.getPublicKeyAsync(seed)
  const { publicKey: pqKey, secretKey: pqSecretKey } = ml_dsa65.keygen(new Uint8Array(32).fill(3))
  const attackerPqKey = ml_dsa65.keygen(new Uint8Array(32).fill(4)).publicKey
  const receiver = new Uint8Array(32).fill(9)

  const ledger = new Ledger(2n, 3n)

  // The account is always identified by edKey. Only the signature scheme changes when it is rotated.
  const edPay = { sender: edKey, receiver, amount: 1n }
  const edPayTxn: Transaction = {
    type: "pay",
    ...edPay,
    scheme: "ed25519",
    signature: await ed.signAsync(payMessage(edPay), seed),
  }
  const pqPay = { sender: edKey, receiver, amount: 2n }
  const pqPayTxn: Transaction = {
    type: "pay",
    ...pqPay,
    scheme: "ml-dsa",
    signature: ml_dsa65.sign(payMessage(pqPay), pqSecretKey),
  }

  // C = 0, then the emergency freeze, then the failed payment.
  // 1. Before the freeze, an Ed25519 signature from edKey is accepted.
  await at(ledger, 0n, [edPayTxn])

  // 2. The emergency freeze disables Ed25519 verification network-wide.
  ledger.disableEd25519()

  // 3. The same Ed25519 payment is now rejected, before any recovery has happened.
  try {
    await at(ledger, 2n, [edPayTxn])
  } catch (error) {
    console.log(`round 2: Ed25519 pay rejected: ${(error as Error).message}`)
  }

  // 4. Commit, reveal, rotate. C = 2: reveal window [4, 7), rotate at 8.
  await at(ledger, 2n, [{ type: "commit", commitment: sha256(NON_BIP32_DOMAIN, seed, edKey, pqKey) }])
  console.log("round 2: owner commits (reveal window [4, 7), rotate at 8)")

  await at(ledger, 4n, [{ type: "reveal", seed, edKey, pqKey }])
  console.log("round 4: owner reveals")

  // An attacker copies the revealed seed but commits later: C = 5 gives window [7, 10) and rotation at 11.
  await at(ledger, 5n, [
    {
      type: "commit",
      commitment: sha256(NON_BIP32_DOMAIN, seed, edKey, attackerPqKey),
    },
  ])
  console.log("round 5: attacker commits the copied seed (rotate at 11)")

  await at(ledger, 7n, [{ type: "reveal", seed, edKey, pqKey: attackerPqKey }])
  console.log("round 7: attacker reveals")

  // The owner rotates at 8; the attacker's pending rotation is cleared at 11 because edKey is taken.
  await at(ledger, 11n)

  // 5. The sender is still edKey, but it now authenticates with ML-DSA.
  await at(ledger, 12n, [pqPayTxn])

  // BIP32: reveal the m/44'/283' node once, then rotate any standard address beneath it.
  const root = fromSeed(new Uint8Array(32).fill(8))
  const node = await xhd.deriveKey(root, [harden(44), harden(283)], true, BIP32DerivationType.Peikert)
  const nodePqKey = ml_dsa65.keygen(new Uint8Array(32).fill(6)).publicKey
  const nodeId = hex(sha256(nodeBytes("Peikert", node)))
  const path = [harden(0), 0, 0]
  const childKey = await xhd.keyGen(root, KeyContext.Address, 0, 0, BIP32DerivationType.Peikert)

  await at(ledger, 13n, [{ type: "commit", commitment: sha256(BIP32_DOMAIN, nodeBytes("Peikert", node), nodePqKey) }])
  await at(ledger, 15n, [{ type: "bip32Reveal", derivationType: "Peikert", coinTypeNode: node, pqKey: nodePqKey }])
  await at(ledger, 19n)

  await at(ledger, 20n, [{ type: "bip32Rotate", derivationType: "Peikert", coinTypeNode: node, edKey: childKey, path }])
  console.log(`round 20: child key points at node: ${ledger.bip32Rotations.get(hex(childKey)) === nodeId}`)

  // Claiming a different account's key at the same path fails the derivation proof.
  const wrongChildKey = await xhd.keyGen(root, KeyContext.Address, 1, 0, BIP32DerivationType.Peikert)
  try {
    await at(ledger, 21n, [
      { type: "bip32Rotate", derivationType: "Peikert", coinTypeNode: node, edKey: wrongChildKey, path },
    ])
  } catch (error) {
    console.log(`round 21: bogus derivation rejected: ${(error as Error).message}`)
  }
}

if (import.meta.main) await example()
