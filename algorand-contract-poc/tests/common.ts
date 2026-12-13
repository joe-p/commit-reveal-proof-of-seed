import { readFileSync } from 'node:fs'
import algosdk from 'algosdk'

const TOKEN = 'a'.repeat(64)
export const algod = new algosdk.Algodv2(TOKEN, 'http://localhost', 4001)
const kmd = new algosdk.Kmd(TOKEN, 'http://localhost', 4002)

export const artifact = (name: string) => readFileSync(new URL(`../artifacts/${name}`, import.meta.url))

/** The seed reveal logicsig, loaded from the exact bytecode puya assembled (and embedded in the app) */
export const seedRevealLsig = () => new algosdk.LogicSigAccount(artifact('NonBip32SeedReveal.bin'))

/** The BIP32 node reveal logicsig */
export const bip32NodeRevealLsig = () => new algosdk.LogicSigAccount(artifact('Bip32NodeReveal.bin'))

/** A funded localnet account from the default KMD wallet */
export async function getDispenser(): Promise<algosdk.Account> {
  const { wallets } = await kmd.listWallets()
  const wallet = wallets.find((w: { name: string }) => w.name === 'unencrypted-default-wallet')
  const { wallet_handle_token: handle } = await kmd.initWalletHandle(wallet.id, '')
  const { addresses } = await kmd.listKeys(handle)
  for (const addr of addresses) {
    const info = await algod.accountInformation(addr).do()
    if (info.amount > 1_000_000_000n) {
      const { private_key: sk } = await kmd.exportKey(handle, '', addr)
      return { addr: algosdk.Address.fromString(addr), sk }
    }
  }
  throw new Error('no funded localnet account')
}

/** algosdk secret keys are seed (32 bytes) || public key (32 bytes) */
export function randomKey() {
  const { sk } = algosdk.generateAccount()
  return { seed: sk.slice(0, 32), edKey: sk.slice(32, 64) }
}

export const concat = (...parts: Uint8Array[]) => new Uint8Array(parts.flatMap((p) => [...p]))

/**
 * Simulates [fee payer, lsig self-pay with note] and returns the lsig txn's failure message (if any) and the
 * logicsig budget it consumed
 */
export async function simulateLsig(
  lsig: algosdk.LogicSigAccount,
  payer: algosdk.Account,
  note: Uint8Array,
  overrides: Partial<algosdk.PaymentTransactionParams> & { fee?: bigint } = {},
) {
  const sp = await algod.getTransactionParams().do()
  const feeTxn = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
    sender: payer.addr,
    receiver: payer.addr,
    amount: 0,
    suggestedParams: { ...sp, flatFee: true, fee: 2n * sp.minFee },
  })
  const reveal = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
    sender: lsig.address(),
    receiver: lsig.address(),
    amount: 0,
    note,
    suggestedParams: { ...sp, flatFee: true, fee: overrides.fee ?? 0n },
    ...overrides,
  })
  algosdk.assignGroupID([feeTxn, reveal])
  const signed = [feeTxn.signTxn(payer.sk), algosdk.signLogicSigTransactionObject(reveal, lsig).blob].map((b) =>
    algosdk.decodeSignedTransaction(b),
  )
  const res = await algod
    .simulateTransactions(
      new algosdk.modelsv2.SimulateRequest({
        txnGroups: [new algosdk.modelsv2.SimulateRequestTransactionGroup({ txns: signed })],
      }),
    )
    .do()
  const group = res.txnGroups[0]
  return { failure: group.failureMessage, cost: group.txnResults[1].logicSigBudgetConsumed }
}
