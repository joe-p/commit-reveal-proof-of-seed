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

/** A commitment's reveal window, as returned by `commit` */
type Commit = { revealRound: bigint; expirationRound: bigint }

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
      numGlobalInts: 2,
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

  /** Commits and returns the commitment's reveal window */
  async commit(commitment: Uint8Array) {
    const [c] = await this.commitMany([commitment])
    return c
  }

  /** Commits several commitments in one group (so in the same round) and returns their windows */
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
      const [revealRound, expirationRound] = r.returnValue as bigint[]
      assert.equal(revealRound, confirmedRound + this.revealDelay)
      assert.equal(expirationRound, revealRound + this.revealWindow)
      return { revealRound, expirationRound }
    })
  }

  async reveal(seed: Uint8Array, edKey: Uint8Array, pqKey: Uint8Array, opts: { revealSender?: algosdk.Account } = {}) {
    const sp = await algod.getTransactionParams().do()
    const commitment = commitmentFor(seed, edKey, pqKey)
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
        { appIndex: 0, name: concat(enc.encode('c'), commitment) },
        { appIndex: 0, name: concat(enc.encode('r'), commitment) },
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

  async rotate(commitment: Uint8Array, edKey: Uint8Array) {
    const sp = await algod.getTransactionParams().do()
    const atc = new algosdk.AtomicTransactionComposer()
    atc.addMethodCall({
      appID: this.appId,
      method: method('rotate'),
      methodArgs: [commitment],
      boxes: [
        { appIndex: 0, name: concat(enc.encode('r'), commitment) },
        { appIndex: 0, name: concat(enc.encode('k'), edKey) },
        { appIndex: 0, name: concat(enc.encode('a'), edKey) },
        // Extra empty ref for box IO budget (reading + writing ~1.8KB pq key)
        { appIndex: 0, name: new Uint8Array() },
      ],
      sender: dispenser.addr,
      signer,
      suggestedParams: sp,
    })
    await atc.execute(algod, 4)
  }

  async revealBip32(g: number, node: Uint8Array, pqKey: Uint8Array) {
    const sp = await algod.getTransactionParams().do()
    const commitment = bip32CommitmentFor(g, node, pqKey)
    const atc = new algosdk.AtomicTransactionComposer()
    atc.addMethodCall({
      appID: this.appId,
      method: method('revealBip32'),
      methodArgs: [await this.mbrPayment(1_000_000), g, node, pqKey],
      boxes: [
        { appIndex: 0, name: concat(enc.encode('c'), commitment) },
        { appIndex: 0, name: concat(enc.encode('n'), commitment) },
        { appIndex: 0, name: new Uint8Array() },
        { appIndex: 0, name: new Uint8Array() },
      ],
      sender: dispenser.addr,
      signer,
      suggestedParams: sp,
    })
    await atc.execute(algod, 4)
  }

  async registerBip32(commitment: Uint8Array, g: number, node: Uint8Array) {
    const sp = await algod.getTransactionParams().do()
    const atc = new algosdk.AtomicTransactionComposer()
    atc.addMethodCall({
      appID: this.appId,
      method: method('registerBip32'),
      methodArgs: [commitment],
      boxes: [
        { appIndex: 0, name: concat(enc.encode('n'), commitment) },
        { appIndex: 0, name: concat(enc.encode('b'), nodeId(g, node)) },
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
        { appIndex: 0, name: concat(enc.encode('b'), nodeId(g, node)) },
        { appIndex: 0, name: concat(enc.encode('k'), edKey) },
        { appIndex: 0, name: concat(enc.encode('a'), edKey) },
      ],
      sender: dispenser.addr,
      signer,
      // Covers the 0-fee logicsig txn
      suggestedParams: { ...sp, flatFee: true, fee: 2n * sp.minFee },
    })
    await atc.execute(algod, 4)
    return edKey
  }

  private async readonly(name: string, key: Uint8Array, prefix: string, extraBoxes: Uint8Array[] = []) {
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
   * Reads a pending reveal from its box: ARC4 (byte[32] target, uint64 expirationRound, byte[] pqKey)
   * = bytes32 | u64 | u16 offset | u16 len | key
   */
  private async readRevealBox(commitment: Uint8Array, prefix: string) {
    const { value } = await algod.getApplicationBoxByName(this.appId, concat(enc.encode(prefix), commitment)).do()
    const target = new Uint8Array(value.slice(0, 32))
    const view = new DataView(value.buffer, value.byteOffset)
    const expirationRound = view.getBigUint64(32)
    const offset = view.getUint16(40)
    const len = view.getUint16(offset)
    return { target, expirationRound, pqKey: new Uint8Array(value.slice(offset + 2, offset + 2 + len)) }
  }

  private async readRawBox(key: Uint8Array, prefix: string) {
    const { value } = await algod.getApplicationBoxByName(this.appId, concat(enc.encode(prefix), key)).do()
    return new Uint8Array(value)
  }

  /** getReveal via the app, with the full pq key read from the box and checked against the returned hash */
  async getReveal(commitment: Uint8Array) {
    const [target, expirationRound, pqKeyHash] = (await this.readonly('getReveal', commitment, 'r')) as [
      Uint8Array,
      bigint,
      Uint8Array,
    ]
    const fromBox = await this.readRevealBox(commitment, 'r')
    assert.deepEqual(fromBox.target, new Uint8Array(target))
    assert.equal(fromBox.expirationRound, expirationRound)
    assert.deepEqual(sha256(fromBox.pqKey), new Uint8Array(pqKeyHash))
    return { target: fromBox.target, expirationRound, pqKey: fromBox.pqKey }
  }

  /** getRotatedKeyHash via the app, resolved to the full pq key from the `k` box */
  async getRotatedKey(edKey: Uint8Array) {
    const extra = [concat(enc.encode('a'), edKey)]
    const hash = new Uint8Array((await this.readonly('getRotatedKeyHash', edKey, 'k', extra)) as Uint8Array)
    const pqKey = await this.readRawBox(edKey, 'k')
    assert.deepEqual(sha256(pqKey), hash)
    return pqKey
  }

  /** getBip32Reveal via the app, with the full pq key read from the box and checked against the returned hash */
  async getBip32Reveal(commitment: Uint8Array) {
    const [target, expirationRound, pqKeyHash] = (await this.readonly('getBip32Reveal', commitment, 'n')) as [
      Uint8Array,
      bigint,
      Uint8Array,
    ]
    const fromBox = await this.readRevealBox(commitment, 'n')
    assert.deepEqual(fromBox.target, new Uint8Array(target))
    assert.equal(fromBox.expirationRound, expirationRound)
    assert.deepEqual(sha256(fromBox.pqKey), new Uint8Array(pqKeyHash))
    return { target: fromBox.target, expirationRound, pqKey: fromBox.pqKey }
  }

  /** getRotatedKeyHash for a key rotated under a node, resolved to the node's full pq key from the `b` box */
  async getBip32RotatedKey(edKey: Uint8Array, g: number, node: Uint8Array) {
    const id = nodeId(g, node)
    const extra = [concat(enc.encode('a'), edKey), concat(enc.encode('b'), id)]
    const hash = new Uint8Array((await this.readonly('getRotatedKeyHash', edKey, 'k', extra)) as Uint8Array)
    const pqKey = await this.readRawBox(id, 'b')
    assert.deepEqual(sha256(pqKey), hash)
    return pqKey
  }

  /** The node id an ed key was rotated under, read from its box */
  async getBip32Rotation(edKey: Uint8Array) {
    return this.readRawBox(edKey, 'a')
  }

  /** getNodeKeyHash via the app, resolved to the full pq key from the `b` box */
  async getNodeKey(g: number, node: Uint8Array) {
    const id = nodeId(g, node)
    const hash = new Uint8Array((await this.readonly('getNodeKeyHash', id, 'b')) as Uint8Array)
    const pqKey = await this.readRawBox(id, 'b')
    assert.deepEqual(sha256(pqKey), hash)
    return pqKey
  }
}

describe('ProofOfSeed', () => {
  before(async () => {
    dispenser = await getDispenser()
    signer = algosdk.makeBasicAccountTransactionSigner(dispenser)
  })

  it('commit -> reveal -> rotate on round E+1', async () => {
    const app = await App.deploy()
    const { seed, edKey } = randomKey()
    const pqKey = randomPqKey()
    const commitment = commitmentFor(seed, edKey, pqKey)

    const c = await app.commit(commitment)

    await advanceTo(c.revealRound)
    await app.reveal(seed, edKey, pqKey)

    const reveal = await app.getReveal(commitment)
    assert.deepEqual(reveal, { target: edKey, expirationRound: c.expirationRound, pqKey })
    await assert.rejects(app.getRotatedKey(edKey), /assert failed/)

    // Cannot rotate before E+1 (including on round E)
    await advanceTo(c.expirationRound)
    await assert.rejects(app.rotate(commitment, edKey), /assert failed/)

    // Rotates on round E+1
    await advanceTo(c.expirationRound + 1n)
    await app.rotate(commitment, edKey)
    assert.deepEqual(await app.getRotatedKey(edKey), pqKey)
  })

  it('earlier commitment rotates first regardless of reveal order', async () => {
    const app = await App.deploy()
    const { seed, edKey } = randomKey()
    const honestPq = randomPqKey()
    const attackerPq = randomPqKey()
    const honestCommitment = commitmentFor(seed, edKey, honestPq)
    const attackerCommitment = commitmentFor(seed, edKey, attackerPq)

    const honest = await app.commit(honestCommitment)
    const attacker = await app.commit(attackerCommitment)
    assert.ok(honest.expirationRound < attacker.expirationRound)

    await advanceTo(attacker.revealRound)

    // Both reveals succeed independently regardless of order
    await app.reveal(seed, edKey, attackerPq)
    await app.reveal(seed, edKey, honestPq)

    // On honest's E+1, honest rotates and attacker cannot yet
    await advanceTo(honest.expirationRound + 1n)
    await app.rotate(honestCommitment, edKey)
    assert.deepEqual(await app.getRotatedKey(edKey), honestPq)

    // On attacker's E+1, key is already rotated so attacker is rejected
    await advanceTo(attacker.expirationRound + 1n)
    await assert.rejects(app.rotate(attackerCommitment, edKey), /assert failed/)
    assert.deepEqual(await app.getRotatedKey(edKey), honestPq)
  })

  it('gives each commitment its own reveal window and rotation round', async () => {
    const app = await App.deploy(10n, 10n)
    const a = randomKey()
    const b = randomKey()
    const aPq = randomPqKey()
    const bPq = randomPqKey()
    const aCommitment = commitmentFor(a.seed, a.edKey, aPq)
    const bCommitment = commitmentFor(b.seed, b.edKey, bPq)

    const aCommit = await app.commit(aCommitment)
    await advanceTo(aCommit.revealRound - 5n)
    const bCommit = await app.commit(bCommitment)
    assert.ok(bCommit.revealRound > aCommit.revealRound)

    // a's window is open, b's isn't yet
    await advanceTo(aCommit.revealRound)
    await app.reveal(a.seed, a.edKey, aPq)
    await assert.rejects(app.reveal(b.seed, b.edKey, bPq), /assert failed/)

    // a rotates on a.E+1 while b is still pending
    await advanceTo(bCommit.revealRound)
    await app.reveal(b.seed, b.edKey, bPq)
    await advanceTo(aCommit.expirationRound + 1n)
    await app.rotate(aCommitment, a.edKey)
    assert.deepEqual(await app.getRotatedKey(a.edKey), aPq)
    await assert.rejects(app.getRotatedKey(b.edKey), /assert failed/)

    await advanceTo(bCommit.expirationRound + 1n)
    await app.rotate(bCommitment, b.edKey)
    assert.deepEqual(await app.getRotatedKey(b.edKey), bPq)
  })

  it('a commitment made after seeing a reveal cannot win (even with D=1)', async () => {
    const app = await App.deploy(1n, 10n)
    const { seed, edKey } = randomKey()
    const honestPq = randomPqKey()
    const attackerPq = randomPqKey()
    const honestCommitment = commitmentFor(seed, edKey, honestPq)
    const attackerCommitment = commitmentFor(seed, edKey, attackerPq)

    const honest = await app.commit(honestCommitment)
    await advanceTo(honest.revealRound)
    await app.reveal(seed, edKey, honestPq)

    // The seed is now public, so an attacker commits in a strictly later round (due to D > 0)
    const attacker = await app.commit(attackerCommitment)
    assert.ok(attacker.expirationRound > honest.expirationRound)
    await advanceTo(attacker.revealRound)
    await app.reveal(seed, edKey, attackerPq)

    // Honest rotates on honest.E+1; attacker is rejected on attacker.E+1
    await advanceTo(honest.expirationRound + 1n)
    await app.rotate(honestCommitment, edKey)
    await advanceTo(attacker.expirationRound + 1n)
    await assert.rejects(app.rotate(attackerCommitment, edKey), /assert failed/)
    assert.deepEqual(await app.getRotatedKey(edKey), honestPq)
  })

  it('rejects rotation after round E+1', async () => {
    const app = await App.deploy(5n, 5n)
    const { seed, edKey } = randomKey()
    const pqKey = randomPqKey()
    const commitment = commitmentFor(seed, edKey, pqKey)

    const c = await app.commit(commitment)
    await advanceTo(c.revealRound)
    await app.reveal(seed, edKey, pqKey)

    await advanceTo(c.expirationRound + 2n)
    await assert.rejects(app.rotate(commitment, edKey), /assert failed/)
    await assert.rejects(app.getRotatedKey(edKey), /assert failed/)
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

  it('rejects revealing the same commitment twice', async () => {
    const app = await App.deploy()
    const { seed, edKey } = randomKey()
    const pqKey = randomPqKey()
    const c = await app.commit(commitmentFor(seed, edKey, pqKey))
    await advanceTo(c.revealRound)

    await app.reveal(seed, edKey, pqKey)
    await assert.rejects(app.reveal(seed, edKey, pqKey), /assert failed/)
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

  it('rejects a zero reveal delay or zero reveal window', async () => {
    await assert.rejects(App.deploy(0n, 10n), /assert failed/)
    await assert.rejects(App.deploy(10n, 0n), /assert failed/)
  })

  it('enforces the reveal window', async () => {
    const app = await App.deploy(10n, 10n)
    const { seed, edKey } = randomKey()
    const pqKey = randomPqKey()
    const commitment = commitmentFor(seed, edKey, pqKey)
    const c = await app.commit(commitment)

    // Reveal before R
    await assert.rejects(app.reveal(seed, edKey, pqKey), /assert failed/)

    // Commits are still accepted at/after this commitment's R
    await advanceTo(c.revealRound)
    const late = randomKey()
    await app.commit(commitmentFor(late.seed, late.edKey, pqKey))

    // Reveal at/after E
    await advanceTo(c.expirationRound)
    await assert.rejects(app.reveal(seed, edKey, pqKey), /assert failed/)
    await advanceTo(c.expirationRound + 1n)
    await assert.rejects(app.rotate(commitment, edKey), /assert failed/)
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
    it(`commit -> reveal -> register on round E+1 (${name})`, async () => {
      const app = await App.deploy()
      const node = randomNode(g)
      const pqKey = randomPqKey()
      const commitment = bip32CommitmentFor(g, node, pqKey)

      const c = await app.commit(commitment)

      await advanceTo(c.revealRound)
      await app.revealBip32(g, node, pqKey)

      assert.deepEqual(await app.getBip32Reveal(commitment), {
        target: nodeId(g, node),
        expirationRound: c.expirationRound,
        pqKey,
      })
      await assert.rejects(app.getNodeKey(g, node), /assert failed/)

      // Cannot register on round E
      await advanceTo(c.expirationRound)
      await assert.rejects(app.registerBip32(commitment, g, node), /assert failed/)

      // Registers on round E+1
      await advanceTo(c.expirationRound + 1n)
      await app.registerBip32(commitment, g, node)
      assert.deepEqual(await app.getNodeKey(g, node), pqKey)
    })
  }

  it('earlier commitment registers first regardless of reveal order', async () => {
    const app = await App.deploy()
    const node = randomNode()
    const honestPq = randomPqKey()
    const attackerPq = randomPqKey()
    const honestCommitment = bip32CommitmentFor(PEIKERT, node, honestPq)
    const attackerCommitment = bip32CommitmentFor(PEIKERT, node, attackerPq)

    const honest = await app.commit(honestCommitment)
    const attacker = await app.commit(attackerCommitment)
    assert.ok(honest.expirationRound < attacker.expirationRound)

    await advanceTo(attacker.revealRound)
    await app.revealBip32(PEIKERT, node, attackerPq)
    await app.revealBip32(PEIKERT, node, honestPq)

    await advanceTo(honest.expirationRound + 1n)
    await app.registerBip32(honestCommitment, PEIKERT, node)
    assert.deepEqual(await app.getNodeKey(PEIKERT, node), honestPq)

    await advanceTo(attacker.expirationRound + 1n)
    await assert.rejects(app.registerBip32(attackerCommitment, PEIKERT, node), /assert failed/)
    assert.deepEqual(await app.getNodeKey(PEIKERT, node), honestPq)
  })

  it('rejects registration after round E+1', async () => {
    const app = await App.deploy(5n, 5n)
    const node = randomNode()
    const pqKey = randomPqKey()
    const commitment = bip32CommitmentFor(PEIKERT, node, pqKey)

    const c = await app.commit(commitment)
    await advanceTo(c.revealRound)
    await app.revealBip32(PEIKERT, node, pqKey)

    await advanceTo(c.expirationRound + 2n)
    await assert.rejects(app.registerBip32(commitment, PEIKERT, node), /assert failed/)
    await assert.rejects(app.getNodeKey(PEIKERT, node), /assert failed/)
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
    const commitment = bip32CommitmentFor(PEIKERT, node, pqKey)
    const c = await app.commit(commitment)

    await assert.rejects(app.revealBip32(PEIKERT, node, pqKey), /assert failed/)

    await advanceTo(c.expirationRound)
    await assert.rejects(app.revealBip32(PEIKERT, node, pqKey), /assert failed/)
    await advanceTo(c.expirationRound + 1n)
    await assert.rejects(app.registerBip32(commitment, PEIKERT, node), /assert failed/)
    await assert.rejects(app.getNodeKey(PEIKERT, node), /assert failed/)
  })
})

describe('ProofOfSeed BIP32 rotation', () => {
  before(async () => {
    dispenser = await getDispenser()
    signer = algosdk.makeBasicAccountTransactionSigner(dispenser)
  })

  /** Deploys, commits, reveals, and registers a node on round E+1 */
  async function registeredNode(g: DerivationType = PEIKERT) {
    const app = await App.deploy()
    const node = randomNode(g)
    const pqKey = randomPqKey()
    const commitment = bip32CommitmentFor(g, node, pqKey)
    const c = await app.commit(commitment)
    await advanceTo(c.revealRound)
    await app.revealBip32(g, node, pqKey)
    await advanceTo(c.expirationRound + 1n)
    await app.registerBip32(commitment, g, node)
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

  it('rejects rotation before node is registered on E+1', async () => {
    const app = await App.deploy()
    const node = randomNode()
    const pqKey = randomPqKey()
    const c = await app.commit(bip32CommitmentFor(PEIKERT, node, pqKey))
    await advanceTo(c.revealRound)
    await app.revealBip32(PEIKERT, node, pqKey)
    await assert.rejects(app.rotateBip32(PEIKERT, node, addressPath(0, 0, 0)), /assert failed/)
    await advanceTo(c.expirationRound)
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
    const commitment = bip32CommitmentFor(PEIKERT, account, attackerPq)
    const c = await app.commit(commitment)
    await advanceTo(c.revealRound)
    await app.revealBip32(PEIKERT, account, attackerPq)
    await advanceTo(c.expirationRound + 1n)
    await app.registerBip32(commitment, PEIKERT, account)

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

  it('getRotatedKeyHash still fails for keys with no rotation', async () => {
    const { app, node } = await registeredNode()
    const edKey = publicKey(derivePath(node, addressPath(5, 0, 0), PEIKERT))
    await assert.rejects(app.getBip32RotatedKey(edKey, PEIKERT, node), /assert failed/)
  })
})
