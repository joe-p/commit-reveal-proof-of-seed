import { before, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import algosdk from 'algosdk'
import { algod, artifact, concat, getDispenser, bip32NodeRevealLsig, randomKey, seedRevealLsig } from './common.ts'
import {
  type DerivationType,
  derivePath,
  encodePath,
  harden,
  KHOVRATOVICH,
  PEIKERT,
  publicKey,
  randomRoot,
} from './bip32-ed25519.ts'

const contract = new algosdk.ABIContract(JSON.parse(artifact('ProofOfSeed.arc56.json').toString()))
const method = (name: string) => contract.getMethodByName(name)
const enc = new TextEncoder()

const DOMAIN = enc.encode('proof-of-seed/non-bip32/commit')
const BIP32_DOMAIN = enc.encode('proof-of-seed/bip32/commit')
/** Falcon-1024 public key size, to exercise realistic box/arg sizes */
const PQ_KEY_LEN = 1793

let dispenser: algosdk.Account
let signer: algosdk.TransactionSigner
const lsig = seedRevealLsig()
const lsigSigner = algosdk.makeLogicSigAccountTransactionSigner(lsig)
const bip32Lsig = bip32NodeRevealLsig()
const bip32LsigSigner = algosdk.makeLogicSigAccountTransactionSigner(bip32Lsig)

const sha256 = (data: Uint8Array) => new Uint8Array(createHash('sha256').update(data).digest())

const commitmentFor = (seed: Uint8Array, edKey: Uint8Array, pqKey: Uint8Array) =>
  sha256(concat(DOMAIN, seed, edKey, pqKey))

const bip32CommitmentFor = (g: number, node: Uint8Array, pqKey: Uint8Array) =>
  sha256(concat(BIP32_DOMAIN, new Uint8Array([g]), node, pqKey))

/** Box key / getter argument for a node */
const nodeId = (g: number, node: Uint8Array) => sha256(concat(new Uint8Array([g]), node))

/** A random coin-type node m/44'/283' */
const randomNode = (g: DerivationType = PEIKERT) => derivePath(randomRoot(), [harden(44), harden(283)], g)

/** A standard address path below the coin-type node */
const addressPath = (account: number, change: number, index: number) => [harden(account), change, index]

const randomPqKey = () => crypto.getRandomValues(new Uint8Array(PQ_KEY_LEN))

const lastRound = async () => (await algod.status().do()).lastRound

/** Localnet is in dev mode (one block per txn group), so send no-op payments until the next txn lands in `round` */
async function advanceTo(round: bigint) {
  while ((await lastRound()) + 1n < round) {
    const sp = await algod.getTransactionParams().do()
    const txn = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
      sender: dispenser.addr,
      receiver: dispenser.addr,
      amount: 0,
      note: crypto.getRandomValues(new Uint8Array(8)),
      suggestedParams: sp,
    })
    await algod.sendRawTransaction(txn.signTxn(dispenser.sk)).do()
    await algosdk.waitForConfirmation(algod, txn.txID(), 4)
  }
}

/** A commitment's sequence number and reveal window, as returned by `commit` */
type Commit = { index: bigint; revealRound: bigint; expirationRound: bigint }

class App {
  readonly appId: bigint
  readonly revealDelay: bigint
  readonly revealWindow: bigint

  constructor(appId: bigint, revealDelay: bigint, revealWindow: bigint) {
    this.appId = appId
    this.revealDelay = revealDelay
    this.revealWindow = revealWindow
  }

  get address() {
    return algosdk.getApplicationAddress(this.appId)
  }

  /** Deploys a fresh app where each commitment can be revealed from `revealDelay` rounds after it, for `revealWindow` rounds */
  static async deploy(revealDelay = 10n, revealWindow = 10n) {
    const atc = new algosdk.AtomicTransactionComposer()
    atc.addMethodCall({
      appID: 0,
      method: method('create'),
      methodArgs: [revealDelay, revealWindow],
      approvalProgram: artifact('ProofOfSeed.approval.bin'),
      clearProgram: artifact('ProofOfSeed.clear.bin'),
      numGlobalInts: 3,
      numGlobalByteSlices: 0,
      numLocalInts: 0,
      numLocalByteSlices: 0,
      sender: dispenser.addr,
      signer,
      suggestedParams: await algod.getTransactionParams().do(),
    })
    const { txIDs } = await atc.execute(algod, 4)
    const { applicationIndex } = await algod.pendingTransactionInformation(txIDs[0]).do()
    const app = new App(applicationIndex!, revealDelay, revealWindow)

    // Base account MBR, so box MBR deltas are all callers need to cover
    const sp = await algod.getTransactionParams().do()
    const fund = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
      sender: dispenser.addr,
      receiver: app.address,
      amount: 100_000,
      suggestedParams: sp,
    })
    await algod.sendRawTransaction(fund.signTxn(dispenser.sk)).do()
    await algosdk.waitForConfirmation(algod, fund.txID(), 4)
    return app
  }

  private async mbrPayment(amount: number) {
    const sp = await algod.getTransactionParams().do()
    return {
      txn: algosdk.makePaymentTxnWithSuggestedParamsFromObject({
        sender: dispenser.addr,
        receiver: this.address,
        amount,
        // Keeps otherwise identical payments in one group distinct
        note: crypto.getRandomValues(new Uint8Array(8)),
        suggestedParams: sp,
      }),
      signer,
    }
  }

  /** Commits and returns the commitment's sequence number and reveal window */
  async commit(commitment: Uint8Array) {
    const [c] = await this.commitMany([commitment])
    return c
  }

  /** Commits several commitments in one group (so in the same round) and returns their sequence numbers and windows */
  async commitMany(commitments: Uint8Array[]): Promise<Commit[]> {
    const atc = new algosdk.AtomicTransactionComposer()
    for (const commitment of commitments) {
      atc.addMethodCall({
        appID: this.appId,
        method: method('commit'),
        methodArgs: [await this.mbrPayment(100_000), commitment],
        boxes: [{ appIndex: 0, name: concat(enc.encode('c'), commitment) }],
        sender: dispenser.addr,
        signer,
        suggestedParams: await algod.getTransactionParams().do(),
      })
    }
    const { methodResults, confirmedRound } = await atc.execute(algod, 4)
    return methodResults.map((r) => {
      const [index, revealRound, expirationRound] = r.returnValue as bigint[]
      assert.equal(revealRound, confirmedRound + this.revealDelay)
      assert.equal(expirationRound, revealRound + this.revealWindow)
      return { index, revealRound, expirationRound }
    })
  }

  async reveal(seed: Uint8Array, edKey: Uint8Array, pqKey: Uint8Array, opts: { revealSender?: algosdk.Account } = {}) {
    const sp = await algod.getTransactionParams().do()
    const revealSender = opts.revealSender?.addr ?? lsig.address()
    const revealTxn = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
      sender: revealSender,
      receiver: revealSender,
      amount: 0,
      note: concat(seed, edKey),
      suggestedParams: { ...sp, flatFee: true, fee: 0n },
    })
    const revealSigner = opts.revealSender
      ? algosdk.makeBasicAccountTransactionSigner(opts.revealSender)
      : lsigSigner

    const atc = new algosdk.AtomicTransactionComposer()
    atc.addMethodCall({
      appID: this.appId,
      method: method('reveal'),
      methodArgs: [await this.mbrPayment(1_000_000), { txn: revealTxn, signer: revealSigner }, pqKey],
      boxes: [
        { appIndex: 0, name: concat(enc.encode('c'), commitmentFor(seed, edKey, pqKey)) },
        { appIndex: 0, name: concat(enc.encode('r'), edKey) },
        // Extra empty refs for box IO budget (reveal box holds a ~1.8KB pq key)
        { appIndex: 0, name: new Uint8Array() },
        { appIndex: 0, name: new Uint8Array() },
      ],
      sender: dispenser.addr,
      signer,
      // Covers the 0-fee logicsig txn
      suggestedParams: { ...sp, flatFee: true, fee: 2n * sp.minFee },
    })
    await atc.execute(algod, 4)
  }

  async revealBip32(g: number, node: Uint8Array, pqKey: Uint8Array) {
    const sp = await algod.getTransactionParams().do()
    const atc = new algosdk.AtomicTransactionComposer()
    atc.addMethodCall({
      appID: this.appId,
      method: method('revealBip32'),
      methodArgs: [await this.mbrPayment(1_000_000), g, node, pqKey],
      boxes: [
        { appIndex: 0, name: concat(enc.encode('c'), bip32CommitmentFor(g, node, pqKey)) },
        { appIndex: 0, name: concat(enc.encode('n'), nodeId(g, node)) },
        { appIndex: 0, name: new Uint8Array() },
        { appIndex: 0, name: new Uint8Array() },
      ],
      sender: dispenser.addr,
      signer,
      suggestedParams: sp,
    })
    await atc.execute(algod, 4)
  }

  /**
   * Rotates edKey under a registered node, proven by the Bip32NodeReveal logicsig with note g || node || edKey || path.
   * `edKey` defaults to the key derived from the node via `path`.
   */
  async rotateBip32(
    g: number,
    node: Uint8Array,
    path: number[],
    opts: { edKey?: Uint8Array; proofSender?: algosdk.Account } = {},
  ) {
    const edKey = opts.edKey ?? publicKey(derivePath(node, path, g as DerivationType))
    const sp = await algod.getTransactionParams().do()
    const proofSender = opts.proofSender?.addr ?? bip32Lsig.address()
    const proofTxn = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
      sender: proofSender,
      receiver: proofSender,
      amount: 0,
      note: concat(new Uint8Array([g]), node, edKey, encodePath(node, path, g as DerivationType)),
      suggestedParams: { ...sp, flatFee: true, fee: 0n },
    })
    const proofSigner = opts.proofSender ? algosdk.makeBasicAccountTransactionSigner(opts.proofSender) : bip32LsigSigner

    const atc = new algosdk.AtomicTransactionComposer()
    atc.addMethodCall({
      appID: this.appId,
      method: method('rotateBip32'),
      methodArgs: [await this.mbrPayment(100_000), { txn: proofTxn, signer: proofSigner }],
      boxes: [
        { appIndex: 0, name: concat(enc.encode('n'), nodeId(g, node)) },
        { appIndex: 0, name: concat(enc.encode('a'), edKey) },
        { appIndex: 0, name: new Uint8Array() },
      ],
      sender: dispenser.addr,
      signer,
      // Covers the 0-fee logicsig txn
      suggestedParams: { ...sp, flatFee: true, fee: 2n * sp.minFee },
    })
    await atc.execute(algod, 4)
    return edKey
  }

  private async readonly(name: string, key: Uint8Array, prefix = 'r', extraBoxes: Uint8Array[] = []) {
    const atc = new algosdk.AtomicTransactionComposer()
    atc.addMethodCall({
      appID: this.appId,
      method: method(name),
      methodArgs: [key],
      boxes: [
        { appIndex: 0, name: concat(enc.encode(prefix), key) },
        ...extraBoxes.map((name) => ({ appIndex: 0, name })),
        { appIndex: 0, name: new Uint8Array() },
      ],
      sender: dispenser.addr,
      signer,
      suggestedParams: await algod.getTransactionParams().do(),
    })
    const res = await atc.simulate(algod)
    const failure = res.simulateResponse.txnGroups[0].failureMessage
    if (failure) throw new Error(failure)
    return res.methodResults[0].returnValue
  }

  /**
   * Reads the full reveal from its box: ARC4 (uint64 commitIndex, uint64 expirationRound, byte[] pqKey)
   * = u64 | u64 | u16 offset | u16 len | key
   */
  private async readRevealBox(key: Uint8Array, prefix = 'r') {
    const { value } = await algod.getApplicationBoxByName(this.appId, concat(enc.encode(prefix), key)).do()
    const view = new DataView(value.buffer, value.byteOffset)
    const commitIndex = view.getBigUint64(0)
    const expirationRound = view.getBigUint64(8)
    const offset = view.getUint16(16)
    const len = view.getUint16(offset)
    return { commitIndex, expirationRound, pqKey: value.slice(offset + 2, offset + 2 + len) }
  }

  /** getReveal via the app, with the full pq key read from the box and checked against the returned hash */
  async getReveal(edKey: Uint8Array) {
    const [commitIndex, expirationRound, pqKeyHash] = (await this.readonly('getReveal', edKey)) as [
      bigint,
      bigint,
      Uint8Array,
    ]
    const fromBox = await this.readRevealBox(edKey)
    assert.equal(fromBox.commitIndex, commitIndex)
    assert.equal(fromBox.expirationRound, expirationRound)
    assert.deepEqual(sha256(fromBox.pqKey), new Uint8Array(pqKeyHash))
    return { commitIndex, expirationRound, pqKey: fromBox.pqKey }
  }

  /** getRotatedKeyHash via the app, resolved to the full pq key from the box */
  async getRotatedKey(edKey: Uint8Array) {
    const extra = [concat(enc.encode('a'), edKey)]
    const hash = new Uint8Array((await this.readonly('getRotatedKeyHash', edKey, 'r', extra)) as Uint8Array)
    const { pqKey } = await this.readRevealBox(edKey)
    assert.deepEqual(sha256(pqKey), hash)
    return pqKey
  }

  /** getBip32Reveal via the app, with the full pq key read from the box and checked against the returned hash */
  async getBip32Reveal(g: number, node: Uint8Array) {
    const id = nodeId(g, node)
    const [commitIndex, expirationRound, pqKeyHash] = (await this.readonly('getBip32Reveal', id, 'n')) as [
      bigint,
      bigint,
      Uint8Array,
    ]
    const fromBox = await this.readRevealBox(id, 'n')
    assert.equal(fromBox.commitIndex, commitIndex)
    assert.equal(fromBox.expirationRound, expirationRound)
    assert.deepEqual(sha256(fromBox.pqKey), new Uint8Array(pqKeyHash))
    return { commitIndex, expirationRound, pqKey: fromBox.pqKey }
  }

  /** getRotatedKeyHash for a key rotated under a node, resolved to the node's full pq key */
  async getBip32RotatedKey(edKey: Uint8Array, g: number, node: Uint8Array) {
    const id = nodeId(g, node)
    const extra = [concat(enc.encode('a'), edKey), concat(enc.encode('n'), id)]
    const hash = new Uint8Array((await this.readonly('getRotatedKeyHash', edKey, 'r', extra)) as Uint8Array)
    const { pqKey } = await this.readRevealBox(id, 'n')
    assert.deepEqual(sha256(pqKey), hash)
    return pqKey
  }

  /** The node id an ed key was rotated under, read from its box */
  async getBip32Rotation(edKey: Uint8Array) {
    const { value } = await algod.getApplicationBoxByName(this.appId, concat(enc.encode('a'), edKey)).do()
    return new Uint8Array(value)
  }

  /** getNodeKeyHash via the app, resolved to the full pq key from the box */
  async getNodeKey(g: number, node: Uint8Array) {
    const id = nodeId(g, node)
    const hash = new Uint8Array((await this.readonly('getNodeKeyHash', id, 'n')) as Uint8Array)
    const { pqKey } = await this.readRevealBox(id, 'n')
    assert.deepEqual(sha256(pqKey), hash)
    return pqKey
  }
}

describe('ProofOfSeed', () => {
  before(async () => {
    dispenser = await getDispenser()
    signer = algosdk.makeBasicAccountTransactionSigner(dispenser)
  })

  it('commit -> reveal -> rotate', async () => {
    const app = await App.deploy()
    const { seed, edKey } = randomKey()
    const pqKey = randomPqKey()

    const c = await app.commit(commitmentFor(seed, edKey, pqKey))

    await advanceTo(c.revealRound)
    await app.reveal(seed, edKey, pqKey)

    const reveal = await app.getReveal(edKey)
    assert.deepEqual(reveal, { commitIndex: c.index, expirationRound: c.expirationRound, pqKey })
    await assert.rejects(app.getRotatedKey(edKey), /assert failed/)

    await advanceTo(c.expirationRound)
    assert.deepEqual(await app.getRotatedKey(edKey), pqKey)
  })

  it('earliest commitment wins regardless of reveal order', async () => {
    const app = await App.deploy()
    const { seed, edKey } = randomKey()
    const honestPq = randomPqKey()
    const attackerPq = randomPqKey()

    const honest = await app.commit(commitmentFor(seed, edKey, honestPq))
    const attacker = await app.commit(commitmentFor(seed, edKey, attackerPq))
    assert.ok(honest.index < attacker.index)

    await advanceTo(attacker.revealRound)

    // Later commitment revealed first is accepted...
    await app.reveal(seed, edKey, attackerPq)
    assert.equal((await app.getReveal(edKey)).commitIndex, attacker.index)

    // ...then replaced by the earlier commitment
    await app.reveal(seed, edKey, honestPq)
    assert.deepEqual(await app.getReveal(edKey), {
      commitIndex: honest.index,
      expirationRound: honest.expirationRound,
      pqKey: honestPq,
    })

    // The later one can't take it back
    await assert.rejects(app.reveal(seed, edKey, attackerPq), /assert failed/)

    await advanceTo(honest.expirationRound)
    assert.deepEqual(await app.getRotatedKey(edKey), honestPq)
  })

  it('orders commitments made in the same round', async () => {
    const app = await App.deploy()
    const { seed, edKey } = randomKey()
    const firstPq = randomPqKey()
    const secondPq = randomPqKey()

    // Both commits land in the same group, and so in the same round with the same window
    const [first, second] = await app.commitMany([
      commitmentFor(seed, edKey, firstPq),
      commitmentFor(seed, edKey, secondPq),
    ])
    assert.equal(second.index, first.index + 1n)
    assert.equal(second.revealRound, first.revealRound)

    await advanceTo(first.revealRound)
    await app.reveal(seed, edKey, secondPq)
    await app.reveal(seed, edKey, firstPq)
    await assert.rejects(app.reveal(seed, edKey, secondPq), /assert failed/)

    await advanceTo(first.expirationRound)
    assert.deepEqual(await app.getRotatedKey(edKey), firstPq)
  })

  it('gives each commitment its own reveal window', async () => {
    const app = await App.deploy(10n, 10n)
    const a = randomKey()
    const b = randomKey()
    const aPq = randomPqKey()
    const bPq = randomPqKey()

    const aCommit = await app.commit(commitmentFor(a.seed, a.edKey, aPq))
    await advanceTo(aCommit.revealRound - 5n)
    const bCommit = await app.commit(commitmentFor(b.seed, b.edKey, bPq))
    assert.ok(bCommit.revealRound > aCommit.revealRound)

    // a's window is open, b's isn't yet
    await advanceTo(aCommit.revealRound)
    await app.reveal(a.seed, a.edKey, aPq)
    await assert.rejects(app.reveal(b.seed, b.edKey, bPq), /assert failed/)

    // a is final while b is still pending
    await advanceTo(bCommit.revealRound)
    await app.reveal(b.seed, b.edKey, bPq)
    await advanceTo(aCommit.expirationRound)
    assert.deepEqual(await app.getRotatedKey(a.edKey), aPq)
    await assert.rejects(app.getRotatedKey(b.edKey), /assert failed/)

    await advanceTo(bCommit.expirationRound)
    assert.deepEqual(await app.getRotatedKey(b.edKey), bPq)
  })

  it('a commitment made after seeing a reveal cannot win', async () => {
    const app = await App.deploy(5n, 10n)
    const { seed, edKey } = randomKey()
    const honestPq = randomPqKey()
    const attackerPq = randomPqKey()

    const honest = await app.commit(commitmentFor(seed, edKey, honestPq))
    await advanceTo(honest.revealRound)
    await app.reveal(seed, edKey, honestPq)

    // The seed is now public, so anyone can commit to it, but only with a later sequence number
    const attacker = await app.commit(commitmentFor(seed, edKey, attackerPq))
    assert.ok(attacker.index > honest.index)
    await advanceTo(attacker.revealRound)
    await assert.rejects(app.reveal(seed, edKey, attackerPq), /assert failed/)

    await advanceTo(honest.expirationRound)
    assert.deepEqual(await app.getRotatedKey(edKey), honestPq)
  })

  it('rejects reveals without a matching commitment', async () => {
    const app = await App.deploy()
    const { seed, edKey } = randomKey()
    const pqKey = randomPqKey()
    const c = await app.commit(commitmentFor(seed, edKey, pqKey))
    await advanceTo(c.revealRound)

    // Different pq key than committed
    await assert.rejects(app.reveal(seed, edKey, randomPqKey()), /assert failed/)
    // Nothing committed at all
    const other = randomKey()
    await assert.rejects(app.reveal(other.seed, other.edKey, pqKey), /assert failed/)
  })

  it('rejects a seed that does not derive the ed key', async () => {
    const app = await App.deploy()
    const { seed } = randomKey()
    const { edKey } = randomKey()
    const pqKey = randomPqKey()
    // Commitment matches, but the logicsig must still reject
    const c = await app.commit(commitmentFor(seed, edKey, pqKey))
    await advanceTo(c.revealRound)
    await assert.rejects(app.reveal(seed, edKey, pqKey), /rejected by logic/)
  })

  it('rejects a reveal txn not sent by the logicsig', async () => {
    const app = await App.deploy()
    const { seed, edKey } = randomKey()
    const pqKey = randomPqKey()
    const c = await app.commit(commitmentFor(seed, edKey, pqKey))
    await advanceTo(c.revealRound)
    await assert.rejects(app.reveal(seed, edKey, pqKey, { revealSender: dispenser }), /assert failed/)
  })

  it('rejects duplicate commitments', async () => {
    const app = await App.deploy()
    const { seed, edKey } = randomKey()
    const commitment = commitmentFor(seed, edKey, randomPqKey())
    await app.commit(commitment)
    await assert.rejects(app.commit(commitment), /assert failed/)
  })

  it('rejects a zero reveal window', async () => {
    await assert.rejects(App.deploy(10n, 0n), /assert failed/)
  })

  it('allows a zero reveal delay', async () => {
    const app = await App.deploy(0n, 10n)
    const { seed, edKey } = randomKey()
    const pqKey = randomPqKey()
    const c = await app.commit(commitmentFor(seed, edKey, pqKey))
    await app.reveal(seed, edKey, pqKey)
    await advanceTo(c.expirationRound)
    assert.deepEqual(await app.getRotatedKey(edKey), pqKey)
  })

  it('enforces the reveal window', async () => {
    const app = await App.deploy(10n, 10n)
    const { seed, edKey } = randomKey()
    const pqKey = randomPqKey()
    const c = await app.commit(commitmentFor(seed, edKey, pqKey))

    // Reveal before R
    await assert.rejects(app.reveal(seed, edKey, pqKey), /assert failed/)

    // Commits are still accepted at/after this commitment's R
    await advanceTo(c.revealRound)
    const late = randomKey()
    await app.commit(commitmentFor(late.seed, late.edKey, pqKey))

    // Reveal at/after E
    await advanceTo(c.expirationRound)
    await assert.rejects(app.reveal(seed, edKey, pqKey), /assert failed/)
    await assert.rejects(app.getRotatedKey(edKey), /assert failed/)
  })
})

describe('ProofOfSeed BIP32', () => {
  before(async () => {
    dispenser = await getDispenser()
    signer = algosdk.makeBasicAccountTransactionSigner(dispenser)
  })

  for (const [name, g] of [
    ['Peikert', PEIKERT],
    ['Khovratovich', KHOVRATOVICH],
  ] as const) {
    it(`commit -> reveal -> register (${name})`, async () => {
      const app = await App.deploy()
      const node = randomNode(g)
      const pqKey = randomPqKey()

      const c = await app.commit(bip32CommitmentFor(g, node, pqKey))

      await advanceTo(c.revealRound)
      await app.revealBip32(g, node, pqKey)

      assert.deepEqual(await app.getBip32Reveal(g, node), {
        commitIndex: c.index,
        expirationRound: c.expirationRound,
        pqKey,
      })
      await assert.rejects(app.getNodeKey(g, node), /assert failed/)

      await advanceTo(c.expirationRound)
      assert.deepEqual(await app.getNodeKey(g, node), pqKey)
    })
  }

  it('earliest commitment wins regardless of reveal order', async () => {
    const app = await App.deploy()
    const node = randomNode()
    const honestPq = randomPqKey()
    const attackerPq = randomPqKey()

    const honest = await app.commit(bip32CommitmentFor(PEIKERT, node, honestPq))
    const attacker = await app.commit(bip32CommitmentFor(PEIKERT, node, attackerPq))
    assert.ok(honest.index < attacker.index)

    await advanceTo(attacker.revealRound)
    await app.revealBip32(PEIKERT, node, attackerPq)
    assert.equal((await app.getBip32Reveal(PEIKERT, node)).commitIndex, attacker.index)

    await app.revealBip32(PEIKERT, node, honestPq)
    assert.deepEqual(await app.getBip32Reveal(PEIKERT, node), {
      commitIndex: honest.index,
      expirationRound: honest.expirationRound,
      pqKey: honestPq,
    })

    await assert.rejects(app.revealBip32(PEIKERT, node, attackerPq), /assert failed/)

    await advanceTo(honest.expirationRound)
    assert.deepEqual(await app.getNodeKey(PEIKERT, node), honestPq)
  })

  it('rejects reveals without a matching commitment', async () => {
    const app = await App.deploy()
    const node = randomNode()
    const pqKey = randomPqKey()
    const c = await app.commit(bip32CommitmentFor(PEIKERT, node, pqKey))
    await advanceTo(c.revealRound)

    // Different pq key, node, or derivation type than committed
    await assert.rejects(app.revealBip32(PEIKERT, node, randomPqKey()), /assert failed/)
    await assert.rejects(app.revealBip32(PEIKERT, randomNode(), pqKey), /assert failed/)
    await assert.rejects(app.revealBip32(KHOVRATOVICH, node, pqKey), /assert failed/)
  })

  it('rejects an unknown derivation type', async () => {
    const app = await App.deploy()
    const node = randomNode()
    const pqKey = randomPqKey()
    const c = await app.commit(bip32CommitmentFor(8, node, pqKey))
    await advanceTo(c.revealRound)
    await assert.rejects(app.revealBip32(8, node, pqKey), /assert failed/)
  })

  it('does not accept a non-BIP32 commitment for a BIP32 reveal (domain separation)', async () => {
    const app = await App.deploy()
    const node = randomNode()
    const pqKey = randomPqKey()
    // Same bytes as the BIP32 preimage, but under the non-BIP32 domain
    const c = await app.commit(sha256(concat(DOMAIN, new Uint8Array([PEIKERT]), node, pqKey)))
    await advanceTo(c.revealRound)
    await assert.rejects(app.revealBip32(PEIKERT, node, pqKey), /assert failed/)
  })

  it('enforces the reveal window', async () => {
    const app = await App.deploy(10n, 10n)
    const node = randomNode()
    const pqKey = randomPqKey()
    const c = await app.commit(bip32CommitmentFor(PEIKERT, node, pqKey))

    await assert.rejects(app.revealBip32(PEIKERT, node, pqKey), /assert failed/)

    await advanceTo(c.expirationRound)
    await assert.rejects(app.revealBip32(PEIKERT, node, pqKey), /assert failed/)
    await assert.rejects(app.getNodeKey(PEIKERT, node), /assert failed/)
  })
})

describe('ProofOfSeed BIP32 rotation', () => {
  before(async () => {
    dispenser = await getDispenser()
    signer = algosdk.makeBasicAccountTransactionSigner(dispenser)
  })

  /** Deploys, commits and reveals a node, and returns once E is reached */
  async function registeredNode(g: DerivationType = PEIKERT) {
    const app = await App.deploy()
    const node = randomNode(g)
    const pqKey = randomPqKey()
    const c = await app.commit(bip32CommitmentFor(g, node, pqKey))
    await advanceTo(c.revealRound)
    await app.revealBip32(g, node, pqKey)
    await advanceTo(c.expirationRound)
    return { app, node, pqKey }
  }

  for (const [name, g] of [
    ['Peikert', PEIKERT],
    ['Khovratovich', KHOVRATOVICH],
  ] as const) {
    it(`rotates addresses under a registered node (${name})`, async () => {
      const { app, node, pqKey } = await registeredNode(g)
      // Standard BIP32-Ed25519 addresses (account' / change / index)
      for (const path of [addressPath(0, 0, 0), addressPath(0, 0, 1), addressPath(0, 1, 0), addressPath(4, 0, 99)]) {
        const edKey = await app.rotateBip32(g, node, path)
        assert.deepEqual(await app.getBip32Rotation(edKey), nodeId(g, node))
        assert.deepEqual(await app.getBip32RotatedKey(edKey, g, node), pqKey)
      }
    })
  }

  it('rejects rotation before E', async () => {
    const app = await App.deploy()
    const node = randomNode()
    const pqKey = randomPqKey()
    const c = await app.commit(bip32CommitmentFor(PEIKERT, node, pqKey))
    await advanceTo(c.revealRound)
    await app.revealBip32(PEIKERT, node, pqKey)
    await assert.rejects(app.rotateBip32(PEIKERT, node, addressPath(0, 0, 0)), /assert failed/)
  })

  it('rejects an unregistered node', async () => {
    const { app } = await registeredNode()
    // A valid proof, but for a node that was never revealed
    await assert.rejects(app.rotateBip32(PEIKERT, randomNode(), addressPath(0, 0, 0)), /assert failed/)
    // The same node under the other derivation type is a different (unregistered) node
    const { node } = await registeredNode()
    await assert.rejects(app.rotateBip32(KHOVRATOVICH, node, addressPath(0, 0, 0)), /assert failed/)
  })

  it('rejects a key not derived from the node', async () => {
    const { app, node } = await registeredNode()
    const { edKey } = randomKey()
    await assert.rejects(app.rotateBip32(PEIKERT, node, addressPath(0, 0, 0), { edKey }), /rejected by logic/)
  })

  it('rejects the node key itself (empty path)', async () => {
    const { app, node } = await registeredNode()
    await assert.rejects(app.rotateBip32(PEIKERT, node, [], { edKey: publicKey(node) }), /rejected by logic/)
  })

  it("rejects paths that are not account' / change / index", async () => {
    const { app, node } = await registeredNode()
    for (const path of [[0, 0, 0], [harden(0)], [harden(0), 0], [harden(0), harden(0), 0], [harden(0), 0, 0, 0]]) {
      await assert.rejects(app.rotateBip32(PEIKERT, node, path), /rejected by logic/)
    }
  })

  it('a node derived from a revealed node cannot claim its addresses', async () => {
    // Once the coin-type node is public, anyone can derive and register its account node. With the fixed path shape
    // that node can only claim account' / x' / change / index, never the owner's account' / change / index.
    const { app, node, pqKey } = await registeredNode()
    const owned = await app.rotateBip32(PEIKERT, node, addressPath(0, 0, 0))

    const account = derivePath(node, [harden(0)], PEIKERT)
    const attackerPq = randomPqKey()
    const c = await app.commit(bip32CommitmentFor(PEIKERT, account, attackerPq))
    await advanceTo(c.revealRound)
    await app.revealBip32(PEIKERT, account, attackerPq)
    await advanceTo(c.expirationRound)

    // The soft-only path from the account node to the owner's address is rejected
    await assert.rejects(app.rotateBip32(PEIKERT, account, [0, 0], { edKey: owned }), /rejected by logic/)
    assert.deepEqual(await app.getBip32RotatedKey(owned, PEIKERT, node), pqKey)
  })

  it('rejects a proof not sent by the logicsig', async () => {
    const { app, node } = await registeredNode()
    await assert.rejects(app.rotateBip32(PEIKERT, node, addressPath(0, 0, 0), { proofSender: dispenser }), /assert failed/)
  })

  it('rejects rotating the same key twice', async () => {
    const { app, node } = await registeredNode()
    await app.rotateBip32(PEIKERT, node, addressPath(0, 0, 0))
    await assert.rejects(app.rotateBip32(PEIKERT, node, addressPath(0, 0, 0)), /assert failed/)
  })

  it('getRotatedKeyHash still fails for keys with no reveal or rotation', async () => {
    const { app, node } = await registeredNode()
    const edKey = publicKey(derivePath(node, addressPath(5, 0, 0), PEIKERT))
    await assert.rejects(app.getBip32RotatedKey(edKey, PEIKERT, node), /assert failed/)
  })
})
