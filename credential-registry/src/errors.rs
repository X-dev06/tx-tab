/// All contract error codes.
///
/// These are returned as `Err(ContractError::Xxx)` and surface to callers as
/// SDK `Error` values.  The discriminants are stable — do not renumber them
/// once deployed.
use soroban_sdk::contracterror;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum ContractError {
    // ── Initialisation ────────────────────────────────────────────────────
    /// `initialize()` has already been called.
    AlreadyInitialized = 1,
    /// Caller is not the contract admin.
    Unauthorized = 2,

    // ── Issuer management ─────────────────────────────────────────────────
    /// An issuer with this address is already registered.
    IssuerAlreadyRegistered = 10,
    /// No issuer record found for the given address.
    IssuerNotFound = 11,
    /// The issuer's status is not Approved; it cannot perform issuer actions.
    NotApprovedIssuer = 12,
    /// The issuer is already in the requested status.
    IssuerAlreadyInStatus = 13,

    // ── Schema management ─────────────────────────────────────────────────
    /// No schema found for the given ID.
    SchemaNotFound = 20,
    /// A schema with this name + version already exists.
    SchemaDuplicate = 21,

    // ── Credential lifecycle ───────────────────────────────────────────────
    /// No credential found for the given ID.
    CredentialNotFound = 30,
    /// The (issuer, holder, credential_hash) triple has already been issued.
    DuplicateCredential = 31,
    /// `expires_at` is not strictly after `issued_at`.
    InvalidExpiry = 32,
    /// The referenced schema ID does not exist.
    InvalidSchemaId = 33,
    /// A zero-valued hash was supplied where a non-zero hash is required.
    ZeroHash = 34,
    /// The credential is already revoked; revocation is permanent.
    AlreadyRevoked = 35,
    /// The credential is already suspended.
    AlreadySuspended = 36,
    /// The credential is not suspended, so it cannot be reinstated.
    NotSuspended = 37,
    /// Only the original issuer may revoke, suspend, reinstate, or reissue.
    NotOriginalIssuer = 38,
    /// The credential has already been superseded by a newer one.
    AlreadySuperseded = 39,

    // ── Batch operations ──────────────────────────────────────────────────
    /// The batch exceeds the maximum allowed size (MAX_BATCH_SIZE).
    BatchTooLarge = 50,

    // ── Verification tokens ───────────────────────────────────────────────
    /// The token supplied does not match what the holder committed.
    InvalidVerificationToken = 60,
    /// The verification token has expired.
    TokenExpired = 61,
    /// The caller is not the credential holder.
    NotHolder = 62,
}
