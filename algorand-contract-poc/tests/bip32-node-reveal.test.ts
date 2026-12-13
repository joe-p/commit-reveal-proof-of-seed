import { before, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import algosdk from 'algosdk'
import { concat, getDispenser, bip32NodeRevealLsig, randomKey, simulateLsig } from './common.ts'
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

let lsig: algosdk.LogicSigAccount
let dispenser: algosdk.Account

const simulate = (note: Uint8Array, overrides: Parameters<typeof simulateLsig>[3] = {}) =>
  simulateLsig(lsig, dispenser, note, overrides)

/** note = g || coin_type_node || ed_key || path */
const note = (g: number, node: Uint8Array, edKey: Uint8Array, path: number[]) =>
  concat(new Uint8Array([g]), node, edKey, encodePath(node, path, g as DerivationType))

/** A standard address path below the coin-type node: account' / change / index */
const addressPath = (account: number, change: number, index: number) => [harden(account), change, index]

/** A coin-type node m/44'/283' and an address under it */
function coinTypeCase(g: DerivationType, path = addressPath(0, 0, 0)) {
  const node = derivePath(randomRoot(), [harden(44), harden(283)], g)
  return { node, path, edKey: publicKey(derivePath(node, path, g)) }
}

/** Offsets in a valid note: g (1) | node (96) | ed_key (32) | account' (4) | change (4) | A (32) | index (4) | A (32) */
const ACCOUNT = 129
const CHANGE = 133
const WITNESSES = [137, 173]
const INDEX = 169

describe('Bip32NodeReveal', () => {
  before(async () => {
    lsig = bip32NodeRevealLsig()
    dispenser = await getDispenser()
  })

  for (const [name, g] of [
    ['Peikert', PEIKERT],
    ['Khovratovich', KHOVRATOVICH],
  ] as const) {
    it(`accepts account' / change / index under the coin-type node (${name})`, async () => {
      for (const [account, change, index] of [
        [0, 0, 0],
        [0, 0, 1],
        [0, 1, 0],
        [3, 0, 12345],
        [0x7fffffff, 1, 0x7fffffff],
      ]) {
        const { node, path, edKey } = coinTypeCase(g, addressPath(account, change, index))
        const { failure, cost } = await simulate(note(g, node, edKey, path))
        assert.equal(failure, undefined, failure)
        if (account === 0 && index === 0 && change === 0) console.log(`${name} account'/change/index lsig cost: ${cost}`)
      }
    })
  }

  it('rejects the wrong derivation type', async () => {
    const { node, path, edKey } = coinTypeCase(PEIKERT)
    const { failure } = await simulate(note(KHOVRATOVICH, node, edKey, path))
    assert.match(failure ?? '', /rejected by logic/)
  })

  it('rejects an unknown derivation type', async () => {
    const { node, path, edKey } = coinTypeCase(PEIKERT)
    const { failure } = await simulate(note(8, node, edKey, path))
    assert.match(failure ?? '', /rejected by logic/)
  })

  it('rejects an ed key from a different node', async () => {
    const a = coinTypeCase(PEIKERT)
    const b = coinTypeCase(PEIKERT)
    const { failure } = await simulate(note(PEIKERT, a.node, b.edKey, a.path))
    assert.match(failure ?? '', /rejected by logic/)
  })

  it('rejects a different path', async () => {
    const { node, edKey } = coinTypeCase(PEIKERT, addressPath(0, 0, 0))
    for (const path of [addressPath(1, 0, 0), addressPath(0, 1, 0), addressPath(0, 0, 1)]) {
      const { failure } = await simulate(note(PEIKERT, node, edKey, path))
      assert.match(failure ?? '', /rejected by logic/)
    }
  })

  for (const [part, offset] of [
    ['kL', 0],
    ['kR', 32],
    ['chain code', 64],
  ] as const) {
    it(`rejects a tweaked ${part}`, async () => {
      const { node, path, edKey } = coinTypeCase(PEIKERT)
      node[offset + 1] ^= 1
      const { failure } = await simulate(note(PEIKERT, node, edKey, path))
      assert.match(failure ?? '', /rejected by logic/)
    })
  }

  it('rejects an empty path (a node crafted from a known scalar must not claim that key)', async () => {
    // Models an attacker who recovered the scalar x of a victim address V = x*B: they set kL = x with arbitrary
    // kR and cc. publicKey(node) == V, so an empty path would let them claim V.
    for (const g of [PEIKERT, KHOVRATOVICH]) {
      const victim = derivePath(randomRoot(), [harden(44), harden(283), harden(0), 0, 0], g)
      const crafted = concat(victim.slice(0, 32), crypto.getRandomValues(new Uint8Array(64)))
      const victimKey = publicKey(victim)
      assert.deepEqual(publicKey(crafted), victimKey)
      const { failure } = await simulate(note(g, crafted, victimKey, []))
      assert.match(failure ?? '', /rejected by logic/)
    }
  })

  it('rejects soft-only paths (a node crafted from a leaked xpub must not claim its soft subtree)', async () => {
    // Models an attacker who learned the victim's account xpub (public key + chain code) and recovered the account
    // scalar by a discrete log. Soft steps never use kR, so a node with the real kL and cc and a random kR reproduces
    // every soft-derived address under the account.
    for (const g of [PEIKERT, KHOVRATOVICH]) {
      const account = derivePath(randomRoot(), [harden(44), harden(283), harden(0)], g)
      const path = [0, 5]
      const victimKey = publicKey(derivePath(account, path, g))
      const crafted = concat(account.slice(0, 32), crypto.getRandomValues(new Uint8Array(32)), account.slice(64, 96))
      assert.deepEqual(publicKey(derivePath(crafted, path, g)), victimKey)
      const { failure } = await simulate(note(g, crafted, victimKey, path))
      assert.match(failure ?? '', /rejected by logic/)
    }
  })

  it("rejects paths that are not account' / change / index", async () => {
    const root = randomRoot()
    const node = derivePath(root, [harden(44), harden(283)], PEIKERT)
    for (const [from, path] of [
      [node, [harden(0)]],
      [node, [harden(0), 0]],
      [node, [harden(0), harden(0), harden(0)]],
      [node, [harden(0), 0, 0, 0]],
      [node, [harden(0), harden(0), 0, 0]],
      // A full standard path from the root: only the coin-type node can claim a standard address
      [root, [harden(44), harden(283), harden(0), 0, 0]],
    ] as const) {
      const edKey = publicKey(derivePath(from, [...path], PEIKERT))
      const { failure } = await simulate(note(PEIKERT, from, edKey, [...path]))
      assert.match(failure ?? '', /rejected by logic/, `path ${path}`)
    }
  })

  it('rejects a soft account index or a hardened change or address index', async () => {
    const { node, path, edKey } = coinTypeCase(PEIKERT)
    const n = note(PEIKERT, node, edKey, path)
    for (const offset of [ACCOUNT, CHANGE, INDEX]) {
      // Flip the hardened bit (the top bit of the little-endian uint32)
      const bad = n.slice()
      bad[offset + 3] ^= 0x80
      const { failure } = await simulate(bad)
      assert.match(failure ?? '', /rejected by logic/)
    }
  })

  it('rejects a wrong public key witness', async () => {
    const { node, path, edKey } = coinTypeCase(PEIKERT)
    const n = note(PEIKERT, node, edKey, path)
    for (const offset of WITNESSES) {
      const bad = n.slice()
      bad.set(randomKey().edKey, offset)
      const { failure } = await simulate(bad)
      assert.match(failure ?? '', /rejected by logic/)
    }
  })

  it('rejects a malformed note', async () => {
    const { node, path, edKey } = coinTypeCase(PEIKERT)
    const n = note(PEIKERT, node, edKey, path)
    assert.equal(n.length, 205)
    for (const bad of [n.slice(0, n.length - 1), n.slice(0, 129), concat(n, new Uint8Array(1))]) {
      const { failure } = await simulate(bad)
      assert.match(failure ?? '', /rejected by logic/)
    }
  })

  it('rejects a non-zero fee, rekey, or close', async () => {
    const { node, path, edKey } = coinTypeCase(PEIKERT)
    const n = note(PEIKERT, node, edKey, path)
    for (const overrides of [{ fee: 1000n }, { rekeyTo: dispenser.addr }, { closeRemainderTo: dispenser.addr }]) {
      const { failure } = await simulate(n, overrides)
      assert.match(failure ?? '', /rejected by logic/)
    }
  })
})
