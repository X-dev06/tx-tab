# Verifiable Credential Registry

A production-quality Soroban smart contract for issuing and verifying credential hashes on the Stellar network.

Institutions (schools, training bodies, certifiers) publish SHA-256 hashes of credential documents on-chain.  Anyone — an employer, a background-check service, a government agency — can verify a credential's authenticity and status without contacting the issuer, without downloading the full document, and without exposing any personal data.

---

## Table of contents

1. [Privacy design](#privacy-design)
2. [Credential lifecycle](#credential-lifecycle)
3. [Verification rules](#verification-rules)
4. [Roles](#roles)
5. [TTL strategy (storage rent)](#ttl-strategy)
6. [Architecture](#architecture)
7. [Build and test](#build-and-test)
8. [Deploy to testnet](#deploy-to-testnet)
9. [Contract functions reference](#contract-functions-reference)
10. [Known limitations](#known-limitations)
11. [Design assumptions](#design-assumptions)

---

## Privacy design

**No personally-identifiable information (PII) is stored on-chain.**

| What you might expect | What is actually stored |
|---|---|
| Student name | Nothing |
| Grade / score | Nothing |
| Course title | Nothing |
| Institution metadata URL | `metadata_uri_hash` — SHA-256 of the off-chain document |
| Full credential document | `credential_hash` — SHA-256 of the off-chain document |
| Holder identity | A Stellar `Address` (a secp256k1/ed25519 public key) |

The `holder` field is a Stellar address.  Holders without a Stellar wallet can derive a deterministic contract-compatible address from their own pseudonymous identifier off-chain (e.g. a university student ID hashed to an Ed25519 keypair) and use that as their holder address.

The credential document itself — containing names, grades, and all PII — lives off-chain (e.g. a university's secure document store or a decentralised storage network like IPFS).  The on-chain hash is a tamper-evident fingerprint: if the document changes by even one byte, the hash changes, and `verify_hash()` will not find it.

### Soulbound (non-transferable) credentials

The `holder` field is set at issuance and never changes.  There is no transfer function.  An employer verifying a credential should confirm that the wallet presenting it matches the `holder` field — this is a social + cryptographic guarantee.

---

## Credential lifecycle

```
Admin
  │
  ├── register_issuer(issuer, name, metadata_uri_hash)   → status: Pending
  ├── approve_issuer(issuer)                              → status: Approved
  ├── suspend_issuer(issuer)                              → status: Suspended
  └── remove_issuer(issuer)                               → status: Removed

Issuer (must be Approved)
  │
  ├── issue_credential(holder, cred_hash, schema_id, expires_at?)   → credential_id
  ├── batch_issue([IssueRequest…])                                   → [credential_id…]
  │
  ├── revoke_credential(credential_id, reason_code)   ← permanent
  ├── suspend_credential(credential_id)               ← temporary
  ├── reinstate_credential(credential_id)             ← undoes suspend
  └── reissue_credential(old_id, new_hash, new_expires?)
        ├── marks old credential: Superseded (links to new_id)
        └── issues new credential: Valid

Holder
  └── create_verification_token(cred_id, verifier, expires_at, token_hash)
        → verifier calls check_verification_token(token_hash)

Anyone
  ├── verify_credential(credential_id) → VerificationResult
  ├── verify_hash(credential_hash)     → Option<credential_id>
  ├── credentials_by_holder(holder, start, limit)
  ├── credentials_by_issuer(issuer, start, limit)
  ├── get_credential(id), get_issuer(addr), get_schema(id)
```

---

## Verification rules

A credential is **valid** if and only if **all** of the following hold:

| # | Rule | Failure field |
|---|---|---|
| 1 | A credential record exists for the given ID | `exists = false` |
| 2 | `credential.status == Valid` | `credential_status` |
| 3 | `ledger.timestamp() < expires_at` (if set) | `is_expired = true` |
| 4 | The issuer's current status is `Approved` | `issuer_status` |

The `VerificationResult` struct exposes every dimension so a verifier can display a precise reason for failure (e.g. "credential revoked" vs "issuer suspended" vs "expired").

### Issuer suspension policy

When an issuer is suspended or removed, **all credentials they ever issued immediately fail rule 4**.  This is intentional: an issuer's suspension signals that the institution's authority is in question, so relying parties should seek confirmation from another source.  The credential record itself is not modified — if the admin re-approves the issuer, existing credentials become valid again (unless they were individually revoked).

---

## Roles

| Role | Who | What they can do |
|---|---|---|
| **Admin** | The address set in `initialize()` | Register/approve/suspend/remove issuers; register schemas |
| **Issuer** | An approved institution | Issue, revoke, suspend, reinstate, reissue credentials they own |
| **Holder** | The credential owner (an Address) | Create time-limited verification tokens |
| **Verifier** | Anyone | Call `verify_credential`, `verify_hash`, `credentials_by_*`, `get_*` |

The admin does **not** manage individual credentials.  An issuer manages only their **own** credentials — `revoke_credential` will reject calls from any address other than the original issuer.

---

## TTL strategy

Soroban charges storage rent in XLM.  Persistent storage entries are deleted if their TTL (time-to-live, measured in ledgers) reaches zero and the entry has not been bumped.

### Constants (see `storage.rs`)

| Constant | Value | Rationale |
|---|---|---|
| `LEDGERS_PER_YEAR` | 6,311,520 | 5-second average ledger close time |
| `MIN_PERSISTENT_TTL` | 63,115,200 (10 years) | Credentials must survive long-term |
| `INSTANCE_TTL` | 525,960 (30 days) | Admin/counter data; bumped on every call |
| `TOKEN_TTL` | 17,280 (24 hours) | Verification tokens are short-lived |

### Who pays and how to bump

Every read or write operation on a credential, issuer, or schema record bumps its TTL to `MIN_PERSISTENT_TTL` ledgers from the current ledger.  This means:

- **Issuers** pay the initial rent cost when they issue credentials (the transaction fee covers the TTL up front).
- **Verifiers** who call `verify_credential` incidentally bump the TTL, keeping frequently-verified credentials alive at no extra cost to the issuer.
- **Credentials that are never read** will expire after ~10 years from the last access.

### Long-lived credential strategy (keeper service)

For credentials that must survive indefinitely (e.g. a 50-year-old PhD), you should run a **TTL keeper service**:

1. Maintain an off-chain list of important credential IDs.
2. Periodically (e.g. every 5 years) invoke `get_credential(id)` for each one — this bumps the TTL another 10 years.
3. Alternatively, Stellar has a `bump_footprint_expiration` operation that can be used to extend ledger entry TTLs without a contract call.

The contract does not auto-fund rent.  The institution or the contract operator must ensure their Stellar account holds enough XLM to cover storage costs.

---

## Architecture

```
credential-registry/
├── Cargo.toml
└── src/
    ├── lib.rs        # Contract entry points, auth guards, orchestration
    ├── types.rs      # Data model: Issuer, Credential, Schema, VerificationResult, …
    ├── errors.rs     # #[contracterror] enum with stable discriminants
    ├── storage.rs    # DataKey enum, TTL constants, bump helpers
    ├── events.rs     # Event emission helpers
    ├── verify.rs     # Pure verification logic (no mutations)
    └── test.rs       # 19 test functions covering all specified scenarios
```

### Index design

Rather than storing a `Vec<BytesN<32>>` per holder or issuer (which grows unboundedly and must be fully loaded just to append), the contract uses a **monotonic counter + positional keys** pattern:

```
HolderCredentialCount(holder)     → u64            # total count
HolderCredential(holder, pos)     → BytesN<32>     # credential ID at position pos
```

Pagination reads only the requested window (`start..start+limit`), paying proportional fees.  The index never shrinks (revoking a credential does not remove its index entry), so position numbers are stable.

---

## Build and test

### Prerequisites

```bash
# Install Rust
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source ~/.cargo/env

# Add the WebAssembly target (Rust 1.84+ required for wasm32v1-none)
rustup target add wasm32v1-none

# Install the Stellar CLI (must be major version >= soroban-sdk major, i.e. v30+)
cargo install --locked stellar-cli --features opt
```

### Run tests

Tests run on the native host target — no WASM target needed.

```bash
cd credential-registry
cargo test
```

### Build the WASM binary

soroban-sdk v30 requires building through `stellar contract build`, which sets the
`STELLAR_CLI_VERSION` environment variable the SDK build script checks.

```bash
# Preferred: use stellar-cli (handles spec-shaking and correct flags automatically)
stellar contract build

# Alternative: set the env var yourself and use cargo directly
STELLAR_CLI_VERSION=30.0.0 cargo build --target wasm32v1-none --release
```

The optimised binary is written to:
```
target/wasm32v1-none/release/credential_registry.wasm
```

---

## Deploy to testnet

### 1. Create and fund a testnet identity

```bash
stellar keys generate --global admin --network testnet
stellar keys fund admin --network testnet
```

### 2. Deploy the contract

```bash
CONTRACT_ID=$(stellar contract deploy \
  --wasm target/wasm32v1-none/release/credential_registry.wasm \
  --source admin \
  --network testnet)
echo "Contract ID: $CONTRACT_ID"
```

### 3. Initialize the contract

```bash
ADMIN_ADDRESS=$(stellar keys address admin)

stellar contract invoke \
  --id "$CONTRACT_ID" \
  --source admin \
  --network testnet \
  -- \
  initialize \
  --admin "$ADMIN_ADDRESS"
```

### 4. Register and approve an issuer

```bash
stellar keys generate --global issuer1 --network testnet
ISSUER1_ADDRESS=$(stellar keys address issuer1)

# Compute the SHA-256 of your issuer metadata document off-chain, then:
stellar contract invoke \
  --id "$CONTRACT_ID" \
  --source admin \
  --network testnet \
  -- \
  register_issuer \
  --issuer "$ISSUER1_ADDRESS" \
  --name "Acme University" \
  --metadata_uri_hash "<32-byte-hex-hash>"

stellar contract invoke \
  --id "$CONTRACT_ID" \
  --source admin \
  --network testnet \
  -- \
  approve_issuer \
  --issuer "$ISSUER1_ADDRESS"
```

### 5. Register a schema

```bash
stellar contract invoke \
  --id "$CONTRACT_ID" \
  --source admin \
  --network testnet \
  -- \
  register_schema \
  --name "degree" \
  --version 1
# Returns schema_id = 0
```

### 6. Issue a credential

```bash
# SHA-256 the credential PDF off-chain.
HOLDER_ADDRESS="G..."   # holder's Stellar address
CRED_HASH="<32-byte-hex>"

stellar contract invoke \
  --id "$CONTRACT_ID" \
  --source issuer1 \
  --network testnet \
  -- \
  issue_credential \
  --issuer "$ISSUER1_ADDRESS" \
  --holder "$HOLDER_ADDRESS" \
  --credential_hash "$CRED_HASH" \
  --schema_id 0 \
  --expires_at null
```

### 7. Verify a credential

```bash
# Anyone can call this — no signing required (read-only via RPC simulation).
stellar contract invoke \
  --id "$CONTRACT_ID" \
  --source admin \
  --network testnet \
  -- \
  verify_credential \
  --credential_id "<32-byte-hex>"
```

---

## Contract functions reference

| Function | Auth required | Description |
|---|---|---|
| `initialize(admin)` | admin | One-time setup |
| `register_issuer(issuer, name, metadata_uri_hash)` | admin | Add issuer (Pending) |
| `approve_issuer(issuer)` | admin | Move to Approved |
| `suspend_issuer(issuer)` | admin | Move to Suspended |
| `remove_issuer(issuer)` | admin | Move to Removed (permanent) |
| `register_schema(name, version)` | admin | Add credential type → schema_id |
| `issue_credential(issuer, holder, hash, schema_id, expires_at)` | issuer (Approved) | Issue one credential |
| `batch_issue(issuer, requests)` | issuer (Approved) | Issue up to 50 credentials |
| `revoke_credential(issuer, id, reason_code)` | original issuer | Permanent revocation |
| `suspend_credential(issuer, id)` | original issuer | Temporary suspension |
| `reinstate_credential(issuer, id)` | original issuer | Undo suspension |
| `reissue_credential(issuer, old_id, new_hash, new_expires)` | original issuer (Approved) | Supersede + reissue |
| `verify_credential(id)` | None | Full verification result |
| `verify_hash(hash)` | None | Credential ID by document hash |
| `credentials_by_holder(holder, start, limit)` | None | Paginated holder index |
| `credentials_by_issuer(issuer, start, limit)` | None | Paginated issuer index |
| `get_credential(id)` | None | Raw credential record |
| `get_issuer(address)` | None | Raw issuer record |
| `get_schema(id)` | None | Raw schema record |
| `create_verification_token(holder, cred_id, verifier, expires_at, token_hash)` | holder | Holder-gated sharing |
| `check_verification_token(verifier, token_hash)` | verifier | Redeem a sharing token |

---

## Known limitations

1. **Admin is a single address** — no multisig or DAO governance.  For production, deploy the contract with the admin set to a Stellar multi-sig account or a governance contract.

2. **`verify_hash` stores the first credential ID per document hash** — if the same document hash is issued to two different holders, `verify_hash` returns only the most recently written one.  This is a secondary-index convenience; the canonical lookup is `verify_credential(id)`.

3. **Index entries are append-only** — revoking or superseding a credential does not remove it from the holder/issuer index.  `credentials_by_holder` may return credential IDs with non-Valid status; callers should call `verify_credential` on each one.

4. **No on-chain Merkle batch anchoring** — batch_issue issues each credential individually.  For high-volume issuers (thousands of credentials in one event), a Merkle root anchoring approach would reduce on-chain costs.  This is documented as a stretch goal.

5. **No cross-chain verification** — verification requires a connection to the Stellar RPC.

6. **Admin key rotation is not implemented** — once set, the admin address cannot change.  Add a `transfer_admin(new_admin)` function guarded by `require_auth()` on the current admin if rotation is needed.

7. **Token TTL is fixed** — verification tokens always expire after `TOKEN_TTL` ledgers (~24 hours), regardless of the `expires_at` supplied by the holder.  The holder-supplied `expires_at` is stored and enforced at check time, but the storage entry itself is bumped to `TOKEN_TTL` only.  If `expires_at` is more than 24 hours in the future, the token entry may be garbage-collected before it expires logically.  For longer-lived tokens, increase `TOKEN_TTL` in `storage.rs`.

8. **No holder consent flow** — credentials are issued directly to the holder without requiring their acceptance.  A "holder-pending" state could be added for GDPR-sensitive use cases.

---

## Design assumptions

- **5-second ledger close time** used for TTL calculations (`LEDGERS_PER_YEAR`).
- **Revocation is permanent** by design.  Reissue is the upgrade path.
- **Issuer suspension retroactively invalidates all credentials** — this is a deliberate policy choice: institutions cannot be "half-trusted".
- **Schema IDs are sequential and immutable** — existing schemas cannot be edited; new versions register a new schema.
- **The duplicate-detection key excludes the nonce** — the same (issuer, holder, hash) triple can never be issued twice, even after a reissue (the reissue produces a *new* hash).
- **Credential IDs are pseudorandom** — derived from SHA-256 of (issuer, holder, hash, nonce).  They are not predictable from public data alone.
