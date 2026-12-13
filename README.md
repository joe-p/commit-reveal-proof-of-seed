# Commit-Reveal Proof of Seed

In an emergency where quantum computing advances break Ed25519 signatures, blockchains may need to freeze Ed25519 accounts. This repository describes a protocol for unfreezing an account and rotating it to a post-quantum (PQ) key by proving knowledge of its underlying seed. It includes a proof-of-concept implemented on Algorand, though the protocol itself works for any blockchain.

## Repository Layout

This is a pnpm workspace with two packages:

- [`protocol-example/`](protocol-example) — a minimal, blockchain-agnostic, in-memory implementation of the protocol. It verifies RFC 8032 seed proofs with `@noble/ed25519` and BIP32 derivation proofs with `@algorandfoundation/xhd-wallet-api`.
- [`algorand-contract-poc/`](algorand-contract-poc) — an Algorand smart-contract proof of concept. This only exists to demonstrate the required computation can be done on a real network within current transaction limits. A real implementation MUST be implemented at the protocol level.

## Why This Works

A quantum attacker with a public key `A` can compute its Ed25519 private scalar `a` and forge signatures. However, standard Ed25519 keys derive `a` by hashing a 32-byte seed (`SHA-512(seed)`), and hash preimages remain hard to invert even for quantum computers. Only the legitimate owner knows the original seed (or BIP32 parent node).

Publishing the seed directly would allow anyone watching the mempool to steal it and rotate the account to their own PQ key. To prevent front-running, recovery uses a **commit-reveal** scheme.

## Protocol Overview

### Timeline & Parameters

Two global parameters are fixed by the protocol:
- **`D` (reveal delay)**: Rounds between committing and when a reveal is first accepted (must be `> 0`).
- **`W` (reveal window)**: Rounds during which a commitment can be revealed (must be `> 0`).

A commitment submitted at round **`C`** gets its own reveal window **`[R, E)`** and finalizes on round **`E + 1`**:

```text
C (commit) ──[ delay D ]──▶ R = C + D (reveal opens) ──[ window W ]──▶ E = R + W ──▶ E + 1 (rotate/register)
                              └────── reveal valid while R <= round < E ──────┘
```

### Non-BIP32 Accounts

For standard seed-derived accounts:

1. **Commit** `H(domain || seed || ed_key || pq_key)` at round `C`.
2. **Reveal** `seed` (with proof that `seed` derives `ed_key`) during `R <= round < E`. Reveals are stored per commitment so they never interfere with one another.
3. **Rotate** on round `E + 1`: if `ed_key` has not already been rotated, rotate `ed_key` to `pq_key`.

### BIP32 Accounts (BIP32-Ed25519)

For BIP32 wallets, recovering the Algorand coin-type node once recovers every standard address under it without exposing keys for other blockchains. Here `coin_type_node = kL || kR || cc` is the extended private key at `m/44'/283'`, and `g` is the derivation type (`9` for Peikert, `32` for Khovratovich).

1. **Commit** `H(domain || g || coin_type_node || pq_key)` at round `C`.
2. **Reveal** `g` and `coin_type_node` during `R <= round < E` (stored per commitment).
3. **Register** on round `E + 1`: if `coin_type_node` has not already been registered, bind `coin_type_node` to `pq_key`.
4. **Rotate addresses**: once the node is registered, anyone can submit a derivation proof to rotate any address at `coin_type_node/account'/change/index` to that node's `pq_key`.

### Finality

- **No overwrites:** Rotations and node registrations are written once (only if the key or node does not already exist) on round `E + 1`.
- **Why copying a revealed seed fails:** Because `D > 0`, anyone who sees a revealed seed or node can only commit in a strictly later round `C2 > C1`, giving them a strictly later `E2 + 1 > E1 + 1`. The earlier commitment rotates/registers on `E1 + 1`, so the later commitment is rejected on `E2 + 1`.

## Safety Assumptions

### Censorship Resistance

Safety relies on the network's censorship resistance across the reveal window `W = E - R`. Once an owner's commitment is confirmed on-chain and they broadcast their reveal, an attacker who reads the seed from that reveal can commit to it themselves—but because `D > 0`, their `E + 1` is strictly later, so they can only win if they prevent the owner from revealing before `E` (or, in the smart contract PoC, from executing the rotation on `E + 1`. See note below).

`W` should be chosen so that censoring a transaction for `W` consecutive rounds has negligible probability, and `D` must be positive (`> 0`).

> [!IMPORTANT]
> The E+1 rotation is NOT censorship resistant in a smart contract (or more generally if its triggered via a censorable transaction). In a real protocol implementation, however, the rotation would happen automatically at the beginning of every round.

### BIP32 Path Shape

BIP32 rotation only accepts the standard address path below the coin-type node: `account'/change/index` (one hardened step followed by two soft steps). Addresses on any other path cannot be rotated through the BIP32 flow. This fixed shape protects against two attacks:

- **Preventing child-node hijacking:** The contract cannot verify that a revealed node actually sits at `m/44'/283'` without seeing the wallet root. Once a node `N` is revealed, anyone can derive and commit to a child `N/x`. Because the path depth is fixed, that child can only claim addresses at `N/x/account'/change/index`, which no standard wallet uses. For any standard address, only its coin-type node can claim it.
- **Why the first step must be hardened:** A revealed node is just bytes chosen by whoever committed to it, and a quantum attacker can compute discrete logs:
  - *Empty path:* An attacker could recover the scalar `x` of any victim address `V`, commit to a node with `kL = x`, and claim `V`.
  - *Soft steps only:* Soft derivation depends only on `kL` and `cc`, never on `kR`. An attacker with a victim's `xpub` (public key + chain code, e.g. from a watch-only wallet export) gets `kL` via discrete log and `cc` from the `xpub`, so `(kL, any kR, cc)` reproduces the victim's entire soft subtree.
  - *Hardened first step:* A hardened step hashes `kL || kR`, and neither a discrete log nor an `xpub` reveals `kR`. After it, the derived scalar cannot be steered to a chosen `x` or replayed from public data—serving the same one-way role as `SHA512(seed)` in the non-BIP32 flow. For this reason, `revealBip32` needs no proof of its own; all security comes from checking this derivation at rotation time.

### Cross-Network Keys

Revealing a seed (or a BIP32 node above the coin-type level) publishes it on-chain. This protocol assumes a key is not reused across multiple networks, which is why the BIP32 flow reveals only the Algorand coin-type node (`m/44'/283'`).

## Limitations

Proof of Seed only works when the legitimate owner can extract and reveal a valid preimage (either an RFC 8032 32-byte seed or a BIP32-Ed25519 `coin_type_node`). Accounts whose keys cannot produce one cannot be recovered through this protocol:

- **Cloud KMS & HSMs (e.g. AWS KMS, GCP KMS, hardware security modules):** Keys are generated inside managed or tamper-resistant hardware and cannot be exported. Callers can request signatures, but can never retrieve the underlying seed.
- **MPC / Threshold Signature Schemes (TSS):** Distributed key generation typically creates shares of the Ed25519 private scalar `a` directly rather than hashing a seed, so no `SHA-512(seed)` preimage exists at all.
- **Hardware wallets without a seed backup:** If a user still has a working signing device that does not allow raw seed export, and has lost their recovery phrase, they cannot extract the seed or coin-type node needed to recover.
- **Non-standard key generation or derivation paths:** Keys constructed directly from a raw Ed25519 scalar (without `SHA-512(seed)`), or BIP32 addresses derived on paths outside the standard shape (`m/44'/283'/account'/change/index`), are not supported.

Users and institutions relying on KMS, HSMs, or MPC should proactively migrate to post-quantum keys before an emergency freeze becomes necessary.

## Comparison with ZK Seed Proofs (Ed25519 PoKoS)

An alternative approach is proving knowledge of an Ed25519 seed in zero knowledge rather than revealing it, as proposed in [ePrint 2025/1368](https://eprint.iacr.org/2025/1368) and implemented in Solana's [`ed25519-pokos-program`](https://github.com/solana-program/ed25519-pokos-program/tree/main/prover) using a Plonky3 STARK.

Both designs rely on the same property—that `SHA-512` preimages remain hard to invert even if Ed25519 is broken—and share the same [limitations](#limitations) for KMS/HSM, MPC, and raw-scalar keys. They differ primarily in the trade-off between **zero-knowledge secrecy** and **simplicity/cost**:

| | Proof of Seed (Commit-Reveal) | Ed25519 PoKoS (Plonky3 STARK) |
| --- | --- | --- |
| **Seed secrecy** | Reveals the seed (or BIP32 coin-type node) on-chain. Unsafe for non-BIP32 keys reused across networks; BIP32 wallets isolate other chains by revealing only `m/44'/283'`. | Zero-knowledge. The seed never leaves the prover and can safely be reused across chains or to derive PQ keys from the same root. |
| **Front-running defense** | Commit-reveal with `D > 0` and finalization on `E + 1`; relies on L1 censorship resistance across reveal window `W`. | Cryptographic: a 32-byte `context` (e.g., hash of the PQ key) is bound into the Fiat-Shamir transcript. No reveal window needed. |
| **Client cost** | Negligible compute and memory (microseconds; runs on mobile and browser wallets). | Heavy: ~1.8 s and ~5.6 GB peak RAM at default 100-bit settings (`log_blowup = 10`; ~2.9 GB at `log_blowup = 9`). |
| **Proof / payload size** | 64 bytes (non-BIP32) or 205 bytes (BIP32) + 32-byte commitment. | ~66 KB serialized STARK (~62–69 KB depending on blowup). |
| **On-chain verification** | Single atomic group using existing opcodes (`sha512`, `ed25519verify_bare`). | ~75 ms natively; on-chain verification requires uploading the proof to a buffer account and verifying it across multiple transactions. |
| **BIP32 wallet support** | Supports BIP32-Ed25519 directly; one coin-type reveal recovers all standard addresses beneath it. | RFC 8032 32-byte seeds only. Covers SLIP-0010 wallets one address at a time (each leaf key is an RFC 8032 seed), but cannot batch-recover a tree or verify BIP32-Ed25519 unclamped scalars. |
| **Complexity & assumptions** | Minimal: SHA-256, SHA-512, and Ed25519 verification; small, easily auditable logic. | High: custom STARK AIR proving SHA-512 and non-native 255-bit Ed25519 scalar multiplication in a 31-bit field, plus FRI soundness assumptions. |

In short, ZK seed proofs eliminate the reveal window and protect cross-network seed reuse, while commit-reveal avoids multi-gigabyte client proving, ~66 KB proofs, and complex STARK verification—and natively handles Algorand's BIP32-Ed25519 wallets.

## Algorand Proof-of-Concept Implementation

In production, this protocol would live at the consensus/protocol layer. This repository implements it with smart contracts to demonstrate that verification fits within existing AVM transaction size and compute limits without special exceptions.

### Components

- [`algorand-contract-poc/contracts/proof-of-seed.algo.ts`](algorand-contract-poc/contracts/proof-of-seed.algo.ts) — Stateful app managing commitments, reveals, and final PQ key registrations.
- [`algorand-contract-poc/contracts/seed-reveal.algo.ts`](algorand-contract-poc/contracts/seed-reveal.algo.ts) — Stateless LogicSig proving a 32-byte seed derives an Ed25519 public key.
- [`algorand-contract-poc/contracts/bip32-node-reveal.algo.ts`](algorand-contract-poc/contracts/bip32-node-reveal.algo.ts) — Stateless LogicSig proving a BIP32-Ed25519 `coin_type_node` derives an Ed25519 public key via `account'/change/index`.
- [`algorand-contract-poc/tests/bip32-ed25519.ts`](algorand-contract-poc/tests/bip32-ed25519.ts) — Reference derivation used by tests, cross-checked against `@algorandfoundation/xhd-wallet-api` (including its `keyGen` addresses).

### Commit/Reveal App

[`algorand-contract-poc/contracts/proof-of-seed.algo.ts`](algorand-contract-poc/contracts/proof-of-seed.algo.ts) sets global `D > 0` and `W > 0` at creation. Each commitment stores its own `(R, E)`. Reveals are stored per commitment so concurrent reveals never conflict, and final rotations/registrations are written only on round `E + 1` if not already present. Callers fund any box MBR increase with the `mbrPay` transaction in each call.

| Available When | Method | Behavior |
| --- | --- | --- |
| Always | `commit(mbrPay, commitment)` | Stores `commitment => (R, E)` with `R = round + D` and `E = R + W`, and returns it. Commitment is `sha256("proof-of-seed/non-bip32/commit" \|\| seed \|\| ed_key \|\| pq_key)` or `sha256("proof-of-seed/bip32/commit" \|\| g \|\| coin_type_node \|\| pq_key)`. Rejects duplicates. |
| `R <= round < E` | `reveal(mbrPay, seedRevealTxn, pq_key)` | Verifies `seedRevealTxn` is sent by `NonBip32SeedReveal` (proving `seed` derives `ed_key`) and that the matching commitment exists. Stores `commitment => (ed_key, E, pq_key)` in box `"r"`. |
| `round === E + 1` | `rotate(commitment)` | Verifies `commitment` was revealed and `ed_key` is not already rotated. Deletes the pending reveal box and stores `ed_key => pq_key` in box `"k"`. |
| `R <= round < E` | `revealBip32(mbrPay, g, coin_type_node, pq_key)` | Verifies the matching BIP32 commitment exists. Stores `commitment => (node_id, E, pq_key)` in box `"n"`, where `node_id = sha256(g \|\| coin_type_node)`. No LogicSig is needed here because a node only gains rights over addresses later proven beneath it. |
| `round === E + 1` | `registerBip32(commitment)` | Verifies `commitment` was revealed and `node_id` is not already registered. Deletes the pending reveal box and stores `node_id => pq_key` in box `"b"`. |
| After node registered | `rotateBip32(mbrPay, proofTxn)` | Verifies `proofTxn` is sent by `Bip32NodeReveal` (proving `ed_key` derives from `coin_type_node` via `account'/change/index`), that `node_id` is registered, and that `ed_key` is not already rotated. Stores `ed_key => node_id` in box `"a"` (only 32 bytes per address instead of duplicating `pq_key`). Anyone can submit this once the node is registered. |
| After key rotated | `getRotatedKeyHash(ed_key)` | Returns `sha256(pq_key)` for `ed_key` from its non-BIP32 rotation or its BIP32 rotation. |
| After node registered | `getNodeKeyHash(node_id)` | Returns `sha256(pq_key)` for the registered BIP32 node. |

> **Why getters return hashes:** PQ keys (such as 1,793-byte Falcon-1024 keys) exceed the 1,024-byte ABI return limit, so read methods return `sha256(pq_key)`. The full key can be read directly from the `"k" || ed_key` box (non-BIP32) or `"b" || node_id` box (BIP32).

### Non-BIP32 Seed Reveal LogicSig

[`algorand-contract-poc/contracts/seed-reveal.algo.ts`](algorand-contract-poc/contracts/seed-reveal.algo.ts) proves that a 32-byte `seed` derives `ed_key` (RFC 8032).

#### Verifying `a*B == A` without scalar multiplication

The AVM does not expose Ed25519 scalar multiplication, so the LogicSig constructs a synthetic signature that verifies only when `A == a*B` (where `a` is the clamped scalar from `SHA512(seed)`):

1. Fix the nonce `r = 1`, so `R = B` (the Ed25519 base point).
2. Compute `h = SHA512(R || A || M) mod L`.
3. Compute `S = (1 + h*a) mod L`.

`ed25519verify_bare` checks `S*B == R + h*A`, which simplifies to `h*(a*B - A) == 0`—holding only if `a*B == A`.

#### Transaction Format & Cost

- **Transaction rules:** Must be a `0 ALGO`, `0 fee` payment from the LogicSig to itself, with no close or rekey, and `note = seed || ed_key` (64 bytes). An app in the same group inspects `gtxn <i> Note` and verifies the sender is the LogicSig address.
- **Requirements & budget:** Requires AVM 13 (`sha512`). Uses ~4,100 of the 20,000 LogicSig opcode budget.

### BIP32 Node Reveal LogicSig

[`algorand-contract-poc/contracts/bip32-node-reveal.algo.ts`](algorand-contract-poc/contracts/bip32-node-reveal.algo.ts) proves that a revealed BIP32-Ed25519 extended private key `coin_type_node = kL || kR || cc` derives `ed_key` along `account'/change/index` (one hardened step, then two soft steps).

#### Derivation & Witness Checks

Each step runs BIP32-Ed25519 private child derivation using HMAC-SHA512 built from `sha512`:
- **Hardened step (`account'`):** Hashes `kL || kR || i`.
- **Soft steps (`change`, `index`):** Hash `A || i`, where `A = kL*B` is the current node's public key. Because the AVM cannot compute `A`, it is passed as a witness in the note and verified with the same synthetic signature trick.

The final scalar `kL` is used unclamped (per BIP32-Ed25519), and `kL*B == ed_key` is verified the same way.

#### Transaction Format & Cost

- **Transaction rules:** Same `0 ALGO`, `0 fee` self-payment rules as the non-BIP32 LogicSig, with a fixed 205-byte note:
  ```text
  note = g (1) || coin_type_node (96) || ed_key (32) || path (76)
  ```
  - `g`: derivation type (number of zeroed high bits in `zL`): `9` for Peikert, `32` for Khovratovich.
  - `path`: `account' (4) || change (4) || A_account (32) || index (4) || A_change (32)`. Each index is a 4-byte little-endian `uint32` (`account'` hardened, `change` and `index` soft), and each soft index is followed by the 32-byte public key of the node it derives from.
- **Budget & program size:** Costs ~18,830 opcodes (~5,900 per soft step for its witness check). Both opcode budget (`20,000 × group size`) and free program size (`1,000 bytes × group size`) are pooled across the atomic group. Under AVM 13, a LogicSig can be up to 16,000 bytes (bytes beyond the pool cost `0.0001 × min fee` each). At 1,098 bytes, this program fits inside the free pool of any group with 2 or more transactions.

## Running Locally

```sh
pnpm install          # install workspace dependencies
pnpm build            # compile contracts to algorand-contract-poc/artifacts/
pnpm test             # requires `algokit localnet start` (simulate + dev-mode rounds)
pnpm typecheck        # type-check protocol-example/
pnpm example          # run the in-memory protocol example
```
