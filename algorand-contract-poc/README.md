# Algorand Proof-of-Concept Implementation

This package is an Algorand proof of concept for the [Commit-Reveal Proof of Seed](../README.md) protocol. In production, the protocol would live at the consensus/protocol layer. This package implements it with smart contracts to demonstrate that verification fits within existing AVM transaction size and compute limits without special exceptions.

## Components

- [`algorand-contract-poc/contracts/proof-of-seed.algo.ts`](contracts/proof-of-seed.algo.ts) — Stateful app managing commitments, reveals, and final PQ key registrations.
- [`algorand-contract-poc/contracts/seed-reveal.algo.ts`](contracts/seed-reveal.algo.ts) — Stateless LogicSig proving a 32-byte seed derives an Ed25519 public key.
- [`algorand-contract-poc/contracts/bip32-node-reveal.algo.ts`](contracts/bip32-node-reveal.algo.ts) — Stateless LogicSig proving a BIP32-Ed25519 `coin_type_node` derives an Ed25519 public key via `account'/change/index`.
- [`algorand-contract-poc/tests/bip32-ed25519.ts`](tests/bip32-ed25519.ts) — Reference derivation used by tests, cross-checked against `@algorandfoundation/xhd-wallet-api` (including its `keyGen` addresses).

## Commit/Reveal App

[`algorand-contract-poc/contracts/proof-of-seed.algo.ts`](contracts/proof-of-seed.algo.ts) sets global `D > 0` and `W > 0` at creation. Each commitment stores its own `(R, E)`. Reveals are stored per commitment so concurrent reveals never conflict, and final rotations/registrations are written only on round `E + 1` if not already present. Callers fund any box MBR increase with the `mbrPay` transaction in each call.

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

## Non-BIP32 Seed Reveal LogicSig

[`algorand-contract-poc/contracts/seed-reveal.algo.ts`](contracts/seed-reveal.algo.ts) proves that a 32-byte `seed` derives `ed_key` (RFC 8032).

### Verifying `a*B == A` without scalar multiplication

The AVM does not expose Ed25519 scalar multiplication, so the LogicSig constructs a synthetic signature that verifies only when `A == a*B` (where `a` is the clamped scalar from `SHA512(seed)`):

1. Fix the nonce `r = 1`, so `R = B` (the Ed25519 base point).
2. Compute `h = SHA512(R || A || M) mod L`.
3. Compute `S = (1 + h*a) mod L`.

`ed25519verify_bare` checks `S*B == R + h*A`, which simplifies to `h*(a*B - A) == 0`—holding only if `a*B == A`.

### Transaction Format & Cost

- **Transaction rules:** Must be a `0 ALGO`, `0 fee` payment from the LogicSig to itself, with no close or rekey, and `note = seed || ed_key` (64 bytes). An app in the same group inspects `gtxn <i> Note` and verifies the sender is the LogicSig address.
- **Requirements & budget:** Requires AVM 13 (`sha512`). Uses ~4,100 of the 20,000 LogicSig opcode budget.

## BIP32 Node Reveal LogicSig

[`algorand-contract-poc/contracts/bip32-node-reveal.algo.ts`](contracts/bip32-node-reveal.algo.ts) proves that a revealed BIP32-Ed25519 extended private key `coin_type_node = kL || kR || cc` derives `ed_key` along `account'/change/index` (one hardened step, then two soft steps).

### Derivation & Witness Checks

Each step runs BIP32-Ed25519 private child derivation using HMAC-SHA512 built from `sha512`:
- **Hardened step (`account'`):** Hashes `kL || kR || i`.
- **Soft steps (`change`, `index`):** Hash `A || i`, where `A = kL*B` is the current node's public key. Because the AVM cannot compute `A`, it is passed as a witness in the note and verified with the same synthetic signature trick.

The final scalar `kL` is used unclamped (per BIP32-Ed25519), and `kL*B == ed_key` is verified the same way.

### Transaction Format & Cost

- **Transaction rules:** Same `0 ALGO`, `0 fee` self-payment rules as the non-BIP32 LogicSig, with a fixed 205-byte note:
  ```text
  note = g (1) || coin_type_node (96) || ed_key (32) || path (76)
  ```
  - `g`: derivation type (number of zeroed high bits in `zL`): `9` for Peikert, `32` for Khovratovich.
  - `path`: `account' (4) || change (4) || A_account (32) || index (4) || A_change (32)`. Each index is a 4-byte little-endian `uint32` (`account'` hardened, `change` and `index` soft), and each soft index is followed by the 32-byte public key of the node it derives from.
- **Budget & program size:** Costs ~18,830 opcodes (~5,900 per soft step for its witness check). Both opcode budget (`20,000 × group size`) and free program size (`1,000 bytes × group size`) are pooled across the atomic group. Under AVM 13, a LogicSig can be up to 16,000 bytes (bytes beyond the pool cost `0.0001 × min fee` each). At 1,098 bytes, this program fits inside the free pool of any group with 2 or more transactions.
