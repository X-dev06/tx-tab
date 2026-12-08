/// On-chain data types.
///
/// # Privacy design
/// No personally-identifiable information (PII) is stored on-chain.  Every
/// field that could identify a person — name, grade, institution-internal ID —
/// MUST be hashed off-chain before being passed to the contract.  The contract
/// stores only:
///   • `credential_hash`  — SHA-256 (or equivalent) of the full credential document
///   • `metadata_uri_hash` — SHA-256 of the issuer's off-chain profile document
///   • `holder`           — a Stellar `Address` (a public key) which the holder
///                          controls; it reveals nothing beyond the holder's choice
///                          to participate.
///
/// A holder without a Stellar wallet can derive a deterministic contract address
/// from their own pseudonymous identifier off-chain and use that as their holder
/// address.
use soroban_sdk::{contracttype, Address, BytesN, String};

// ─── Issuer ─────────────────────────────────────────────────────────────────

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IssuerStatus {
    Pending,
    Approved,
    Suspended,
    Removed,
}

#[contracttype]
#[derive(Clone, Debug)]
pub struct Issuer {
    /// The issuer's on-chain address (used as the registry key).
    pub address: Address,
    /// Human-readable institution name.  Max 128 bytes enforced off-chain;
    /// no PII should appear here.
    pub name: String,
    /// SHA-256 of the off-chain issuer profile document (metadata URI, logo,
    /// contact details, etc.).  Consumers resolve this via an off-chain index.
    pub metadata_uri_hash: BytesN<32>,
    pub status: IssuerStatus,
    /// Ledger-timestamp at registration (seconds since Unix epoch).
    pub registered_at: u64,
}

// ─── Schema ──────────────────────────────────────────────────────────────────

/// Pre-defined credential types.  New schemas are registered by the admin.
/// Existing schema IDs are immutable once deployed (append-only).
#[contracttype]
#[derive(Clone, Debug)]
pub struct Schema {
    pub id: u32,
    /// E.g. "degree", "certificate", "transcript", "badge".
    pub name: String,
    /// Schema version — allows the issuer to reference an updated document
    /// template without changing the schema ID.
    pub version: u32,
}

// ─── Credential ──────────────────────────────────────────────────────────────

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CredentialStatus {
    /// Issued and not revoked, suspended, or superseded.
    Valid,
    /// Permanently revoked; `revoked_at` and `revocation_reason_code` are set.
    Revoked,
    /// Temporarily suspended; can be reinstated.
    Suspended,
    /// This credential was reissued; `superseded_by` points to the new ID.
    Superseded,
}

/// The core credential record.
///
/// Soulbound by design: `holder` is set at issuance and never changed.  There
/// is no transfer function.  An employer verifying a credential must therefore
/// confirm that the wallet presenting the credential matches the `holder` field.
#[contracttype]
#[derive(Clone, Debug)]
pub struct Credential {
    /// Globally unique ID: SHA-256(issuer || holder || credential_hash || nonce).
    pub id: BytesN<32>,
    /// The issuer who created this credential.
    pub issuer: Address,
    /// The credential owner.  Soulbound — never transferred.
    pub holder: Address,
    /// SHA-256 of the off-chain credential document.  No PII on-chain.
    pub credential_hash: BytesN<32>,
    /// References a Schema record; determines the document template used.
    pub schema_id: u32,
    /// Ledger-timestamp at issuance.
    pub issued_at: u64,
    /// Optional expiry timestamp.  `None` means the credential does not expire.
    pub expires_at: Option<u64>,
    pub status: CredentialStatus,
    /// Set when status transitions to Revoked.
    pub revoked_at: Option<u64>,
    /// Issuer-defined code explaining the revocation reason (e.g. 1 = error,
    /// 2 = misconduct, 3 = superseded — exact taxonomy is off-chain).
    pub revocation_reason_code: Option<u32>,
    /// When status is Superseded, points to the credential that replaced this one.
    pub superseded_by: Option<BytesN<32>>,
}

// ─── Verification result ─────────────────────────────────────────────────────

/// Returned by `verify_credential()`.  Verifiers should check every field
/// rather than relying only on `is_valid`.
#[contracttype]
#[derive(Clone, Debug)]
pub struct VerificationResult {
    /// True only when ALL conditions hold:
    ///   1. The credential exists.
    ///   2. Its status is `Valid`.
    ///   3. It has not expired (if `expires_at` is set).
    ///   4. The issuer's current status is `Approved`.
    pub is_valid: bool,

    /// Whether a credential record was found.
    pub exists: bool,

    /// The credential's own status field.
    pub credential_status: CredentialStatus,

    /// The issuer's current status (may differ from status at issuance).
    pub issuer_status: IssuerStatus,

    /// True if `expires_at` is set and the current ledger time ≥ `expires_at`.
    pub is_expired: bool,

    /// The issuer's address.  `None` only when `exists` is false.
    pub issuer: Option<Address>,

    /// Ledger-timestamp when the credential was issued.  0 when `exists` is false.
    pub issued_at: u64,

    /// Optional expiry timestamp.
    pub expires_at: Option<u64>,

    /// Schema ID for this credential.  0 when `exists` is false.
    pub schema_id: u32,
}

// ─── Input types ─────────────────────────────────────────────────────────────

/// A single item in a `batch_issue()` call.
#[contracttype]
#[derive(Clone, Debug)]
pub struct IssueRequest {
    pub holder: Address,
    pub credential_hash: BytesN<32>,
    pub schema_id: u32,
    /// `None` = no expiry.
    pub expires_at: Option<u64>,
}

// ─── Holder verification token ───────────────────────────────────────────────

/// A time-limited commitment a holder creates to share a credential with a
/// specific verifier without revealing the credential ID on-chain.
///
/// The holder computes `token_hash = SHA-256(credential_id || verifier || salt)`
/// off-chain and publishes it via `create_verification_token()`.  The verifier
/// supplies the pre-image to `check_verification_token()`.
#[contracttype]
#[derive(Clone, Debug)]
pub struct VerificationToken {
    /// The credential this token authorises verification of.
    pub credential_id: BytesN<32>,
    /// Only this verifier may redeem the token.
    pub verifier: Address,
    /// Ledger-timestamp after which the token is no longer valid.
    pub expires_at: u64,
    /// The committed hash: SHA-256(credential_id || verifier || salt).
    pub token_hash: BytesN<32>,
}
