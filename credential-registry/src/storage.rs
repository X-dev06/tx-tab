/// Storage key definitions and TTL helpers.
///
/// # Key layout
///
/// ```text
/// Instance storage (admin, counters, config):
///   DataKey::Admin                        -> Address
///   DataKey::CredentialCounter            -> u64
///   DataKey::SchemaCounter                -> u32
///
/// Persistent storage (long-lived records):
///   DataKey::Issuer(Address)              -> Issuer
///   DataKey::Credential(BytesN<32>)       -> Credential
///   DataKey::Schema(u32)                  -> Schema
///
/// Index entries (persistent, written alongside parent records):
///   DataKey::HolderCredentialCount(Address)        -> u64  (total issued to holder)
///   DataKey::HolderCredential(Address, u64)        -> BytesN<32> (credential ID at pos)
///   DataKey::IssuerCredentialCount(Address)        -> u64
///   DataKey::IssuerCredential(Address, u64)        -> BytesN<32>
///   DataKey::CredentialHashIndex(BytesN<32>)       -> BytesN<32> (credential ID)
///     key = SHA-256(issuer || holder || credential_hash) for duplicate detection
///   DataKey::DuplicateIndex(BytesN<32>)            -> bool
///
/// Verification tokens (persistent, short TTL):
///   DataKey::VerificationToken(BytesN<32>) -> VerificationToken
///     key = token_hash committed by the holder
/// ```
///
/// # Index design rationale
/// Instead of storing a `Vec<BytesN<32>>` per holder/issuer (which grows
/// unboundedly and must be fully loaded to append), we keep a monotonic counter
/// and store each entry as a separate key `(owner, position)`.  Pagination reads
/// only the requested window, paying proportional fees.
///
/// # TTL strategy
/// Soroban charges rent for persistent storage.  Every read and write bumps the
/// TTL to `MIN_PERSISTENT_TTL` ledgers from now.  For credentials that must
/// survive for decades, the contract owner (or a dedicated "TTL keeper" service)
/// should call a bump endpoint periodically.  See the README for details.
use soroban_sdk::{contracttype, Address, BytesN, Env};

// ─── TTL constants ───────────────────────────────────────────────────────────

/// Approximate ledgers per year at 5-second ledger close time.
/// 365.25 days × 24 h × 3600 s / 5 s = 6 311 520 ≈ 6_311_520.
pub const LEDGERS_PER_YEAR: u32 = 6_311_520;

/// Minimum TTL we bump credentials to on every access: 10 years.
/// Any access (read or write) resets the expiry clock.
pub const MIN_PERSISTENT_TTL: u32 = LEDGERS_PER_YEAR * 10;

/// TTL for instance storage (admin, counters): 30 days.
pub const INSTANCE_TTL: u32 = LEDGERS_PER_YEAR / 12;

/// TTL for verification tokens: 24 hours (≈ 17 280 ledgers at 5 s/ledger).
pub const TOKEN_TTL: u32 = 17_280;

// ─── Storage keys ────────────────────────────────────────────────────────────

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    // Instance ────────────────────────────────────────────────────────────
    /// The contract admin's address.
    Admin,
    /// Monotonically increasing counter used to derive unique credential IDs.
    CredentialCounter,
    /// Monotonically increasing counter for schema IDs.
    SchemaCounter,

    // Persistent records ──────────────────────────────────────────────────
    /// Full Issuer record keyed by address.
    Issuer(Address),
    /// Full Credential record keyed by credential ID.
    Credential(BytesN<32>),
    /// Schema record keyed by schema ID.
    Schema(u32),

    // Issuer index ────────────────────────────────────────────────────────
    /// Total number of credentials issued by this issuer.
    IssuerCredentialCount(Address),
    /// The credential ID at position `u64` in the issuer's list.
    IssuerCredential(Address, u64),

    // Holder index ────────────────────────────────────────────────────────
    /// Total number of credentials held by this holder.
    HolderCredentialCount(Address),
    /// The credential ID at position `u64` in the holder's list.
    HolderCredential(Address, u64),

    // Deduplication index ─────────────────────────────────────────────────
    /// Key = SHA-256(issuer_bytes || holder_bytes || credential_hash).
    /// Value = the credential ID, present iff the triple has been issued.
    DuplicateIndex(BytesN<32>),

    // Document-hash index ─────────────────────────────────────────────────
    /// Key = credential_hash (the document hash).
    /// Value = credential ID.  Enables `verify_hash()` lookups.
    CredentialHashIndex(BytesN<32>),

    // Verification tokens ─────────────────────────────────────────────────
    /// Key = token_hash committed by the holder.
    VerificationToken(BytesN<32>),
}

// ─── TTL bump helpers ────────────────────────────────────────────────────────

/// Bump instance storage TTL (admin, counters, config).
#[inline]
pub fn bump_instance(env: &Env) {
    env.storage()
        .instance()
        .extend_ttl(INSTANCE_TTL, INSTANCE_TTL);
}

/// Bump a single persistent storage entry.
#[inline]
pub fn bump_persistent(env: &Env, key: &DataKey) {
    env.storage()
        .persistent()
        .extend_ttl(key, MIN_PERSISTENT_TTL, MIN_PERSISTENT_TTL);
}

/// Bump a verification-token entry (short TTL).
#[inline]
pub fn bump_token(env: &Env, key: &DataKey) {
    env.storage()
        .persistent()
        .extend_ttl(key, TOKEN_TTL, TOKEN_TTL);
}
