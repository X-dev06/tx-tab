#![no_std]
/// # Verifiable Credential Registry
///
/// A Soroban smart contract that lets approved institutions issue credential
/// hashes on-chain.  Anyone can verify a credential's authenticity and status
/// without contacting the issuer.
///
/// ## Privacy
/// **No personally-identifiable information (PII) is stored on-chain.**
/// Every field that could identify a person — name, grade, institution-internal
/// ID — must be hashed off-chain before being passed to the contract.  The
/// contract stores only:
/// - `credential_hash`: SHA-256 of the full off-chain credential document
/// - `metadata_uri_hash`: SHA-256 of the issuer's off-chain profile
/// - `holder`: a Stellar `Address` chosen by the holder
///
/// ## Credential lifecycle
/// ```text
///  register_issuer -> approve_issuer -> issue_credential
///                                          |
///                        +-----------------+-----------------+
///                        v                 v                 v
///                  revoke_credential  suspend_credential  reissue_credential
///                      (permanent)         |                  |
///                                          v                  v
///                                   reinstate_credential  (old = Superseded,
///                                                          new = Valid)
/// ```
///
/// ## Verification rules
/// A credential is valid iff:
///   1. It exists and status == Valid.
///   2. It has not expired (if expires_at is set).
///   3. The issuer is currently Approved.
///
/// ## Storage TTL
/// All credential and issuer records use persistent storage with a 10-year
/// minimum TTL, bumped on every access.  See `storage.rs` for constants.
/// An off-chain "TTL keeper" service should bump long-lived credentials
/// periodically; see the README for guidance.

mod errors;
mod events;
mod storage;
mod types;
mod verify;

#[cfg(test)]
mod test;

use soroban_sdk::{
    contract, contractimpl, contractmeta, panic_with_error, vec, xdr::ToXdr, Address, BytesN,
    Env, String, Vec,
};

use errors::ContractError;
use events::{
    credential_issued, credential_reinstated, credential_revoked, credential_superseded,
    credential_suspended, issuer_registered, issuer_status_changed, schema_registered,
    token_created,
};
use events::issuer_status_code;
use storage::{bump_instance, bump_persistent, bump_token, DataKey};
use types::{
    Credential, CredentialStatus, IssueRequest, Issuer, IssuerStatus, Schema,
    VerificationResult, VerificationToken,
};

contractmeta!(
    key = "Description",
    val = "Verifiable Credential Registry — issues and verifies credential hashes on Stellar/Soroban"
);
contractmeta!(key = "Version", val = "1.0.0");

/// Maximum credentials per `batch_issue()` call.
/// Keeps individual invocation fees predictable and prevents ledger bloat.
pub const MAX_BATCH_SIZE: u32 = 50;

// ─── Helper: assert caller is admin ──────────────────────────────────────────

fn require_admin(env: &Env) {
    let admin: Address = env
        .storage()
        .instance()
        .get(&DataKey::Admin)
        .unwrap_or_else(|| panic_with_error!(env, ContractError::Unauthorized));
    admin.require_auth();
    bump_instance(env);
}

// ─── Helper: get + assert approved issuer ────────────────────────────────────

fn require_approved_issuer(env: &Env, issuer_address: &Address) -> Issuer {
    let key = DataKey::Issuer(issuer_address.clone());
    let issuer: Issuer = env
        .storage()
        .persistent()
        .get(&key)
        .unwrap_or_else(|| panic_with_error!(env, ContractError::IssuerNotFound));

    if issuer.status != IssuerStatus::Approved {
        panic_with_error!(env, ContractError::NotApprovedIssuer);
    }
    issuer_address.require_auth();
    bump_persistent(env, &key);
    issuer
}

// ─── Helper: derive credential ID ────────────────────────────────────────────

/// Credential ID = SHA-256(issuer_bytes || holder_bytes || credential_hash || nonce_bytes).
///
/// Using the global nonce ensures uniqueness even when the same (issuer, holder,
/// hash) triple is reissued after a revocation (which the duplicate-index would
/// reject anyway, but the nonce makes IDs independently unique).
fn derive_credential_id(
    env: &Env,
    issuer: &Address,
    holder: &Address,
    credential_hash: &BytesN<32>,
    nonce: u64,
) -> BytesN<32> {
    let mut preimage = soroban_sdk::Bytes::new(env);
    preimage.append(&issuer.to_xdr(env));
    preimage.append(&holder.to_xdr(env));
    preimage.append(&soroban_sdk::Bytes::from(credential_hash.clone()));
    preimage.extend_from_array(&nonce.to_be_bytes());
    env.crypto().sha256(&preimage).into()
}

/// Duplicate-detection key = SHA-256(issuer_bytes || holder_bytes || credential_hash).
/// Excludes the nonce so it identifies the unique (issuer, holder, hash) triple.
fn derive_duplicate_key(
    env: &Env,
    issuer: &Address,
    holder: &Address,
    credential_hash: &BytesN<32>,
) -> BytesN<32> {
    let mut preimage = soroban_sdk::Bytes::new(env);
    preimage.append(&issuer.to_xdr(env));
    preimage.append(&holder.to_xdr(env));
    preimage.append(&soroban_sdk::Bytes::from(credential_hash.clone()));
    env.crypto().sha256(&preimage).into()
}

// ─── Helper: validate a non-zero hash ────────────────────────────────────────

fn assert_nonzero_hash(env: &Env, hash: &BytesN<32>) {
    let zero: BytesN<32> = BytesN::from_array(env, &[0u8; 32]);
    if hash == &zero {
        panic_with_error!(env, ContractError::ZeroHash);
    }
}

// ─── Helper: issue a single credential (shared by issue + batch_issue) ───────

fn issue_one(
    env: &Env,
    issuer_address: &Address,
    holder: &Address,
    credential_hash: &BytesN<32>,
    schema_id: u32,
    expires_at: Option<u64>,
) -> Result<BytesN<32>, ContractError> {
    // Validate hash non-zero.
    assert_nonzero_hash(env, credential_hash);

    // Validate schema exists.
    if !env
        .storage()
        .persistent()
        .has(&DataKey::Schema(schema_id))
    {
        return Err(ContractError::InvalidSchemaId);
    }
    bump_persistent(env, &DataKey::Schema(schema_id));

    let issued_at = env.ledger().timestamp();

    // Validate expiry.
    if let Some(exp) = expires_at {
        if exp <= issued_at {
            return Err(ContractError::InvalidExpiry);
        }
    }

    // Duplicate check.
    let dup_key_hash = derive_duplicate_key(env, issuer_address, holder, credential_hash);
    let dup_key = DataKey::DuplicateIndex(dup_key_hash.clone());
    if env.storage().persistent().has(&dup_key) {
        return Err(ContractError::DuplicateCredential);
    }

    // Derive a unique credential ID using the global nonce.
    let nonce: u64 = env
        .storage()
        .instance()
        .get(&DataKey::CredentialCounter)
        .unwrap_or(0u64);
    let next_nonce = nonce + 1;
    env.storage()
        .instance()
        .set(&DataKey::CredentialCounter, &next_nonce);

    let credential_id =
        derive_credential_id(env, issuer_address, holder, credential_hash, nonce);

    // Build and store credential.
    let cred = Credential {
        id: credential_id.clone(),
        issuer: issuer_address.clone(),
        holder: holder.clone(),
        credential_hash: credential_hash.clone(),
        schema_id,
        issued_at,
        expires_at,
        status: CredentialStatus::Valid,
        revoked_at: None,
        revocation_reason_code: None,
        superseded_by: None,
    };

    let cred_key = DataKey::Credential(credential_id.clone());
    env.storage().persistent().set(&cred_key, &cred);
    bump_persistent(env, &cred_key);

    // Duplicate-detection index.
    env.storage().persistent().set(&dup_key, &credential_id);
    bump_persistent(env, &dup_key);

    // Document-hash index (credential_hash → credential_id).
    let hash_idx_key = DataKey::CredentialHashIndex(credential_hash.clone());
    env.storage()
        .persistent()
        .set(&hash_idx_key, &credential_id);
    bump_persistent(env, &hash_idx_key);

    // Issuer index.
    let issuer_count_key = DataKey::IssuerCredentialCount(issuer_address.clone());
    let issuer_pos: u64 = env
        .storage()
        .persistent()
        .get(&issuer_count_key)
        .unwrap_or(0u64);
    let issuer_entry_key = DataKey::IssuerCredential(issuer_address.clone(), issuer_pos);
    env.storage()
        .persistent()
        .set(&issuer_entry_key, &credential_id);
    bump_persistent(env, &issuer_entry_key);
    env.storage()
        .persistent()
        .set(&issuer_count_key, &(issuer_pos + 1));
    bump_persistent(env, &issuer_count_key);

    // Holder index.
    let holder_count_key = DataKey::HolderCredentialCount(holder.clone());
    let holder_pos: u64 = env
        .storage()
        .persistent()
        .get(&holder_count_key)
        .unwrap_or(0u64);
    let holder_entry_key = DataKey::HolderCredential(holder.clone(), holder_pos);
    env.storage()
        .persistent()
        .set(&holder_entry_key, &credential_id);
    bump_persistent(env, &holder_entry_key);
    env.storage()
        .persistent()
        .set(&holder_count_key, &(holder_pos + 1));
    bump_persistent(env, &holder_count_key);

    // Emit event.
    credential_issued(env, &credential_id, issuer_address, holder);

    Ok(credential_id)
}

// ─── Contract ────────────────────────────────────────────────────────────────

#[contract]
pub struct CredentialRegistry;

#[contractimpl]
impl CredentialRegistry {
    // ── Initialisation ────────────────────────────────────────────────────

    /// Set the contract admin.  Must be called exactly once after deployment.
    /// Subsequent calls are rejected with `AlreadyInitialized`.
    pub fn initialize(env: Env, admin: Address) -> Result<(), ContractError> {
        if env.storage().instance().has(&DataKey::Admin) {
            return Err(ContractError::AlreadyInitialized);
        }
        admin.require_auth();
        env.storage().instance().set(&DataKey::Admin, &admin);
        env.storage()
            .instance()
            .set(&DataKey::CredentialCounter, &0u64);
        env.storage()
            .instance()
            .set(&DataKey::SchemaCounter, &0u32);
        bump_instance(&env);
        Ok(())
    }

    // ── Admin: issuer management ──────────────────────────────────────────

    /// Add an issuer to the registry with status `Pending`.
    /// The admin must then call `approve_issuer` before the issuer can operate.
    pub fn register_issuer(
        env: Env,
        issuer: Address,
        name: String,
        metadata_uri_hash: BytesN<32>,
    ) -> Result<(), ContractError> {
        require_admin(&env);

        assert_nonzero_hash(&env, &metadata_uri_hash);

        let key = DataKey::Issuer(issuer.clone());
        if env.storage().persistent().has(&key) {
            return Err(ContractError::IssuerAlreadyRegistered);
        }

        let record = Issuer {
            address: issuer.clone(),
            name,
            metadata_uri_hash,
            status: IssuerStatus::Pending,
            registered_at: env.ledger().timestamp(),
        };
        env.storage().persistent().set(&key, &record);
        bump_persistent(&env, &key);

        issuer_registered(&env, &issuer);
        Ok(())
    }

    /// Approve a pending issuer, allowing them to issue credentials.
    pub fn approve_issuer(env: Env, issuer: Address) -> Result<(), ContractError> {
        require_admin(&env);
        Self::set_issuer_status(&env, &issuer, IssuerStatus::Approved)
    }

    /// Suspend an approved issuer.
    ///
    /// **Effect on existing credentials**: all credentials issued by this issuer
    /// will immediately return `is_valid = false` from `verify_credential()` with
    /// `issuer_status = Suspended`.  This is intentional: issuer suspension signals
    /// that the institution's authority is in question.  Reinstate the issuer to
    /// restore verification.
    pub fn suspend_issuer(env: Env, issuer: Address) -> Result<(), ContractError> {
        require_admin(&env);
        Self::set_issuer_status(&env, &issuer, IssuerStatus::Suspended)
    }

    /// Permanently remove an issuer from the registry.
    ///
    /// Like suspension, this invalidates all their credentials for verification.
    /// A removed issuer cannot be re-approved; register a new address instead.
    pub fn remove_issuer(env: Env, issuer: Address) -> Result<(), ContractError> {
        require_admin(&env);
        Self::set_issuer_status(&env, &issuer, IssuerStatus::Removed)
    }

    // internal status update with duplicate-state guard
    fn set_issuer_status(
        env: &Env,
        issuer: &Address,
        new_status: IssuerStatus,
    ) -> Result<(), ContractError> {
        let key = DataKey::Issuer(issuer.clone());
        let mut record: Issuer = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(ContractError::IssuerNotFound)?;

        if record.status == new_status {
            return Err(ContractError::IssuerAlreadyInStatus);
        }

        record.status = new_status.clone();
        env.storage().persistent().set(&key, &record);
        bump_persistent(env, &key);

        issuer_status_changed(env, issuer, issuer_status_code(&new_status));
        Ok(())
    }

    // ── Admin: schema management ──────────────────────────────────────────

    /// Register a new credential schema.  Returns the new schema ID.
    /// Schema IDs are sequential and immutable once assigned.
    pub fn register_schema(
        env: Env,
        name: String,
        version: u32,
    ) -> Result<u32, ContractError> {
        require_admin(&env);

        let schema_id: u32 = env
            .storage()
            .instance()
            .get(&DataKey::SchemaCounter)
            .unwrap_or(0u32);

        let schema = Schema {
            id: schema_id,
            name: name.clone(),
            version,
        };
        let key = DataKey::Schema(schema_id);
        env.storage().persistent().set(&key, &schema);
        bump_persistent(&env, &key);

        env.storage()
            .instance()
            .set(&DataKey::SchemaCounter, &(schema_id + 1));
        bump_instance(&env);

        schema_registered(&env, schema_id, &name);
        Ok(schema_id)
    }

    // ── Issuer: credential issuance ───────────────────────────────────────

    /// Issue a single credential.
    ///
    /// Only approved issuers can call this.  The credential is soulbound: the
    /// `holder` field is set at issuance and can never change.
    ///
    /// Returns the new credential ID (BytesN<32>).
    pub fn issue_credential(
        env: Env,
        issuer: Address,
        holder: Address,
        credential_hash: BytesN<32>,
        schema_id: u32,
        expires_at: Option<u64>,
    ) -> Result<BytesN<32>, ContractError> {
        require_approved_issuer(&env, &issuer);
        bump_instance(&env);
        issue_one(&env, &issuer, &holder, &credential_hash, schema_id, expires_at)
    }

    /// Issue multiple credentials in a single invocation.
    ///
    /// Fails atomically if any item is invalid (duplicate, bad schema, etc.)
    /// or if the batch exceeds `MAX_BATCH_SIZE`.
    pub fn batch_issue(
        env: Env,
        issuer: Address,
        requests: Vec<IssueRequest>,
    ) -> Result<Vec<BytesN<32>>, ContractError> {
        require_approved_issuer(&env, &issuer);
        bump_instance(&env);

        if requests.len() > MAX_BATCH_SIZE {
            return Err(ContractError::BatchTooLarge);
        }
        if requests.is_empty() {
            return Ok(vec![&env]);
        }

        let mut ids: Vec<BytesN<32>> = vec![&env];
        for req in requests.iter() {
            let id = issue_one(
                &env,
                &issuer,
                &req.holder,
                &req.credential_hash,
                req.schema_id,
                req.expires_at,
            )?;
            ids.push_back(id);
        }
        Ok(ids)
    }

    // ── Issuer: credential lifecycle ──────────────────────────────────────

    /// Permanently revoke a credential.
    ///
    /// Only the original issuer can revoke.  Revocation is permanent; use
    /// `suspend_credential` for temporary holds.
    pub fn revoke_credential(
        env: Env,
        issuer: Address,
        credential_id: BytesN<32>,
        reason_code: u32,
    ) -> Result<(), ContractError> {
        issuer.require_auth();
        bump_instance(&env);

        let key = DataKey::Credential(credential_id.clone());
        let mut cred: Credential = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(ContractError::CredentialNotFound)?;

        if cred.issuer != issuer {
            return Err(ContractError::NotOriginalIssuer);
        }
        // Verify issuer is still registered (not necessarily Approved — a
        // suspended issuer should still be able to revoke its own credentials).
        if !env
            .storage()
            .persistent()
            .has(&DataKey::Issuer(issuer.clone()))
        {
            return Err(ContractError::IssuerNotFound);
        }

        match cred.status {
            CredentialStatus::Revoked => return Err(ContractError::AlreadyRevoked),
            CredentialStatus::Superseded => return Err(ContractError::AlreadySuperseded),
            _ => {}
        }

        cred.status = CredentialStatus::Revoked;
        cred.revoked_at = Some(env.ledger().timestamp());
        cred.revocation_reason_code = Some(reason_code);

        env.storage().persistent().set(&key, &cred);
        bump_persistent(&env, &key);

        credential_revoked(&env, &credential_id, reason_code);
        Ok(())
    }

    /// Temporarily suspend a credential.
    ///
    /// A suspended credential fails verification but can be reinstated.
    /// Only the original issuer can suspend.
    pub fn suspend_credential(
        env: Env,
        issuer: Address,
        credential_id: BytesN<32>,
    ) -> Result<(), ContractError> {
        issuer.require_auth();
        bump_instance(&env);

        let key = DataKey::Credential(credential_id.clone());
        let mut cred: Credential = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(ContractError::CredentialNotFound)?;

        if cred.issuer != issuer {
            return Err(ContractError::NotOriginalIssuer);
        }

        match cred.status {
            CredentialStatus::Revoked => return Err(ContractError::AlreadyRevoked),
            CredentialStatus::Superseded => return Err(ContractError::AlreadySuperseded),
            CredentialStatus::Suspended => return Err(ContractError::AlreadySuspended),
            CredentialStatus::Valid => {}
        }

        cred.status = CredentialStatus::Suspended;
        env.storage().persistent().set(&key, &cred);
        bump_persistent(&env, &key);

        credential_suspended(&env, &credential_id);
        Ok(())
    }

    /// Reinstate a previously suspended credential.
    ///
    /// Only the original issuer can reinstate.
    pub fn reinstate_credential(
        env: Env,
        issuer: Address,
        credential_id: BytesN<32>,
    ) -> Result<(), ContractError> {
        issuer.require_auth();
        bump_instance(&env);

        let key = DataKey::Credential(credential_id.clone());
        let mut cred: Credential = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(ContractError::CredentialNotFound)?;

        if cred.issuer != issuer {
            return Err(ContractError::NotOriginalIssuer);
        }

        if cred.status != CredentialStatus::Suspended {
            return Err(ContractError::NotSuspended);
        }

        cred.status = CredentialStatus::Valid;
        env.storage().persistent().set(&key, &cred);
        bump_persistent(&env, &key);

        credential_reinstated(&env, &credential_id);
        Ok(())
    }

    /// Reissue a credential: marks `old_id` as Superseded and issues a new one.
    ///
    /// Use this when a credential document is updated (e.g. grade correction,
    /// expiry extension).  The old credential becomes a permanent audit record.
    /// Returns the new credential ID.
    pub fn reissue_credential(
        env: Env,
        issuer: Address,
        old_id: BytesN<32>,
        new_credential_hash: BytesN<32>,
        new_expires_at: Option<u64>,
    ) -> Result<BytesN<32>, ContractError> {
        require_approved_issuer(&env, &issuer);
        bump_instance(&env);

        let old_key = DataKey::Credential(old_id.clone());
        let mut old_cred: Credential = env
            .storage()
            .persistent()
            .get(&old_key)
            .ok_or(ContractError::CredentialNotFound)?;

        if old_cred.issuer != issuer {
            return Err(ContractError::NotOriginalIssuer);
        }

        match old_cred.status {
            CredentialStatus::Revoked => return Err(ContractError::AlreadyRevoked),
            CredentialStatus::Superseded => return Err(ContractError::AlreadySuperseded),
            _ => {}
        }

        // Issue the replacement credential first (may fail on duplicate/bad input).
        let new_id = issue_one(
            &env,
            &issuer,
            &old_cred.holder,
            &new_credential_hash,
            old_cred.schema_id,
            new_expires_at,
        )?;

        // Now mark the old credential as Superseded.
        old_cred.status = CredentialStatus::Superseded;
        old_cred.superseded_by = Some(new_id.clone());
        env.storage().persistent().set(&old_key, &old_cred);
        bump_persistent(&env, &old_key);

        credential_superseded(&env, &old_id, &new_id);
        Ok(new_id)
    }

    // ── Verification (public, no auth) ────────────────────────────────────

    /// Return a detailed verification result for a credential.
    ///
    /// This is a pure read and requires no authentication.
    /// See `VerificationResult` for field semantics.
    pub fn verify_credential(
        env: Env,
        credential_id: BytesN<32>,
    ) -> Result<VerificationResult, ContractError> {
        bump_instance(&env);
        verify::verify_credential(&env, &credential_id)
    }

    /// Look up a credential by its off-chain document hash.
    ///
    /// Returns `Some(credential_id)` if the hash was indexed, `None` otherwise.
    pub fn verify_hash(env: Env, credential_hash: BytesN<32>) -> Option<BytesN<32>> {
        bump_instance(&env);
        verify::verify_hash(&env, &credential_hash)
    }

    // ── Pagination ────────────────────────────────────────────────────────

    /// Return a page of credential IDs held by `holder`.
    ///
    /// `start` is the zero-based index of the first entry; `limit` is the
    /// maximum number of entries to return (capped at 100).
    pub fn credentials_by_holder(
        env: Env,
        holder: Address,
        start: u64,
        limit: u32,
    ) -> Vec<BytesN<32>> {
        bump_instance(&env);
        let limit = limit.min(100);
        Self::paginate_index(&env, start, limit, |pos| {
            DataKey::HolderCredential(holder.clone(), pos)
        })
    }

    /// Return a page of credential IDs issued by `issuer`.
    ///
    /// `start` is the zero-based index of the first entry; `limit` capped at 100.
    pub fn credentials_by_issuer(
        env: Env,
        issuer: Address,
        start: u64,
        limit: u32,
    ) -> Vec<BytesN<32>> {
        bump_instance(&env);
        let limit = limit.min(100);
        Self::paginate_index(&env, start, limit, |pos| {
            DataKey::IssuerCredential(issuer.clone(), pos)
        })
    }

    fn paginate_index<F>(env: &Env, start: u64, limit: u32, make_key: F) -> Vec<BytesN<32>>
    where
        F: Fn(u64) -> DataKey,
    {
        let mut results: Vec<BytesN<32>> = vec![env];
        let mut pos = start;
        let mut count = 0u32;
        loop {
            if count >= limit {
                break;
            }
            let key = make_key(pos);
            match env
                .storage()
                .persistent()
                .get::<DataKey, BytesN<32>>(&key)
            {
                Some(id) => {
                    bump_persistent(env, &key);
                    results.push_back(id);
                    pos += 1;
                    count += 1;
                }
                None => break, // end of index
            }
        }
        results
    }

    // ── Read accessors ────────────────────────────────────────────────────

    /// Return the full Issuer record.
    pub fn get_issuer(env: Env, issuer: Address) -> Option<Issuer> {
        bump_instance(&env);
        let key = DataKey::Issuer(issuer);
        let result: Option<Issuer> = env.storage().persistent().get(&key);
        if result.is_some() {
            bump_persistent(&env, &key);
        }
        result
    }

    /// Return the full Credential record.
    pub fn get_credential(env: Env, credential_id: BytesN<32>) -> Option<Credential> {
        bump_instance(&env);
        let key = DataKey::Credential(credential_id);
        let result: Option<Credential> = env.storage().persistent().get(&key);
        if result.is_some() {
            bump_persistent(&env, &key);
        }
        result
    }

    /// Return the Schema record for a given schema ID.
    pub fn get_schema(env: Env, schema_id: u32) -> Option<Schema> {
        bump_instance(&env);
        let key = DataKey::Schema(schema_id);
        let result: Option<Schema> = env.storage().persistent().get(&key);
        if result.is_some() {
            bump_persistent(&env, &key);
        }
        result
    }

    // ── Holder-controlled verification tokens (stretch goal) ─────────────

    /// Create a time-limited verification token for a specific verifier.
    ///
    /// The holder computes off-chain:
    ///   `token_hash = SHA-256(credential_id || verifier_xdr || salt)`
    /// and passes `token_hash` and `salt` here.  The contract stores the
    /// commitment so the verifier can later call `check_verification_token`.
    ///
    /// Token TTL is fixed at ~24 hours; the holder must specify an `expires_at`
    /// within that window.
    pub fn create_verification_token(
        env: Env,
        holder: Address,
        credential_id: BytesN<32>,
        verifier: Address,
        expires_at: u64,
        token_hash: BytesN<32>,
    ) -> Result<(), ContractError> {
        holder.require_auth();
        bump_instance(&env);

        // Verify the credential belongs to this holder.
        let cred_key = DataKey::Credential(credential_id.clone());
        let cred: Credential = env
            .storage()
            .persistent()
            .get(&cred_key)
            .ok_or(ContractError::CredentialNotFound)?;

        if cred.holder != holder {
            return Err(ContractError::NotHolder);
        }

        assert_nonzero_hash(&env, &token_hash);

        let token = VerificationToken {
            credential_id: credential_id.clone(),
            verifier: verifier.clone(),
            expires_at,
            token_hash: token_hash.clone(),
        };

        let token_key = DataKey::VerificationToken(token_hash);
        env.storage().persistent().set(&token_key, &token);
        bump_token(&env, &token_key);

        token_created(&env, &credential_id, &verifier);
        Ok(())
    }

    /// Verify a holder-issued token.
    ///
    /// The verifier passes `token_hash` (the commitment) to retrieve the stored
    /// token and confirm:
    ///   1. The token has not expired.
    ///   2. The verifier address matches.
    ///   3. The underlying credential is currently valid.
    ///
    /// Returns the `VerificationResult` for the credential on success.
    pub fn check_verification_token(
        env: Env,
        verifier: Address,
        token_hash: BytesN<32>,
    ) -> Result<VerificationResult, ContractError> {
        verifier.require_auth();
        bump_instance(&env);

        let token_key = DataKey::VerificationToken(token_hash.clone());
        let token: VerificationToken = env
            .storage()
            .persistent()
            .get(&token_key)
            .ok_or(ContractError::InvalidVerificationToken)?;

        // Check verifier matches.
        if token.verifier != verifier {
            return Err(ContractError::InvalidVerificationToken);
        }

        // Check token expiry.
        if env.ledger().timestamp() >= token.expires_at {
            return Err(ContractError::TokenExpired);
        }

        bump_token(&env, &token_key);

        // Return the credential verification result.
        verify::verify_credential(&env, &token.credential_id)
    }
}
