import { before, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import algosdk from 'algosdk'
import { concat, getDispenser, randomKey, seedRevealLsig, simulateLsig } from './common.ts'

let lsig: algosdk.LogicSigAccount
let dispenser: algosdk.Account

const simulate = (note: Uint8Array, overrides: Parameters<typeof simulateLsig>[3] = {}) =>
  simulateLsig(lsig, dispenser, note, overrides)

describe('NonBip32SeedReveal', () => {
  before(async () => {
    lsig = seedRevealLsig()
    dispenser = await getDispenser()
  })

  it('accepts a seed that derives the ed key', async () => {
    for (let i = 0; i < 10; i++) {
      const { seed, edKey } = randomKey()
      const { failure, cost } = await simulate(concat(seed, edKey))
      assert.equal(failure, undefined, failure)
      if (i === 0) console.log(`lsig cost: ${cost}`)
    }
  })

  it('rejects a seed that does not derive the ed key', async () => {
    const a = randomKey()
    const b = randomKey()
    const { failure } = await simulate(concat(a.seed, b.edKey))
    assert.match(failure ?? '', /rejected by logic/)
  })

  it('rejects a tweaked seed', async () => {
    const { seed, edKey } = randomKey()
    seed[0] ^= 1
    const { failure } = await simulate(concat(seed, edKey))
    assert.match(failure ?? '', /rejected by logic/)
  })

  it('rejects a malformed note', async () => {
    const { seed, edKey } = randomKey()
    const { failure } = await simulate(concat(seed, edKey).slice(0, 63))
    assert.match(failure ?? '', /rejected by logic/)
  })

  it('rejects a non-zero fee', async () => {
    const { seed, edKey } = randomKey()
    const { failure } = await simulate(concat(seed, edKey), { fee: 1000n })
    assert.match(failure ?? '', /rejected by logic/)
  })

  it('rejects a rekey', async () => {
    const { seed, edKey } = randomKey()
    const { failure } = await simulate(concat(seed, edKey), { rekeyTo: dispenser.addr })
    assert.match(failure ?? '', /rejected by logic/)
  })

  it('rejects a close', async () => {
    const { seed, edKey } = randomKey()
    const { failure } = await simulate(concat(seed, edKey), { closeRemainderTo: dispenser.addr })
    assert.match(failure ?? '', /rejected by logic/)
  })
})
