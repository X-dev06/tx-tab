/// Verification logic.
///
/// `verify_credential` and `verify_hash` are pure reads — no state mutations,
/// no auth required.  They are intentionally public so any party can call them.
///
/// # Verification rules
/// A credential is VALID iff ALL of the following hold:
///   1. A Credential record exists for the given ID.
///   2. `credential.status == Valid`.
///   3. If `expires_at` is set, `env.ledger().timestamp() < expires_at`.
///   4. The issuer record exists and its status is `Approved`.
///
/// When an issuer is suspended or removed, ALL credentials they issued
/// immediately fail rule 4.  This is a deliberate policy: issuer suspension
/// casts doubt on the institution's authority; relying parties should seek
/// re-confirmation from the issuer.  The `issuer_status` field in the result
/// lets the verifier distinguish "credential revoked" from "issuer suspended".
use soroban_sdk::{BytesN, Env};

use crate::{
    errors::ContractError,
    storage::{bump_persistent, DataKey},
    types::{CredentialStatus, IssuerStatus, VerificationResult},
};

/// Returns a detailed `VerificationResult`.
///
/// If the credential does not exist, returns a result with `exists = false`
/// and `is_valid = false`.  All other fields are set to safe zero/None defaults.
pub fn verify_credential(
    env: &Env,
    credential_id: &BytesN<32>,
) -> Result<VerificationResult, ContractError> {
    let key = DataKey::Credential(credential_id.clone());

    // If the credential doesn't exist, return a "not found" result rather than
    // an error so callers can distinguish "unknown ID" from "contract failure".
    let Some(cred) = env
        .storage()
        .persistent()
        .get::<DataKey, crate::types::Credential>(&key)
    else {
        return Ok(VerificationResult {
            is_valid: false,
            exists: false,
            credential_status: CredentialStatus::Revoked, // placeholder; exists=false signals this
            issuer_status: IssuerStatus::Removed,         // placeholder
            is_expired: false,
            issuer: None,
            issued_at: 0,
            expires_at: None,
            schema_id: 0,
        });
    };

    bump_persistent(env, &key);

    // Fetch issuer record.
    let issuer_key = DataKey::Issuer(cred.issuer.clone());
    let issuer_status = if let Some(issuer_rec) = env
        .storage()
        .persistent()
        .get::<DataKey, crate::types::Issuer>(&issuer_key)
    {
        bump_persistent(env, &issuer_key);
        issuer_rec.status
    } else {
        // Issuer record missing (should not happen in a well-operated registry).
        IssuerStatus::Removed
    };

    let now = env.ledger().timestamp();
    let is_expired = match cred.expires_at {
        Some(exp) => now >= exp,
        None => false,
    };

    let is_valid = cred.status == CredentialStatus::Valid
        && !is_expired
        && issuer_status == IssuerStatus::Approved;

    Ok(VerificationResult {
        is_valid,
        exists: true,
        credential_status: cred.status,
        issuer_status,
        is_expired,
        issuer: Some(cred.issuer),
        issued_at: cred.issued_at,
        expires_at: cred.expires_at,
        schema_id: cred.schema_id,
    })
}

/// Look up a credential by its document hash.
/// Returns the credential ID if found.
pub fn verify_hash(env: &Env, credential_hash: &BytesN<32>) -> Option<BytesN<32>> {
    let key = DataKey::CredentialHashIndex(credential_hash.clone());
    let result = env
        .storage()
        .persistent()
        .get::<DataKey, BytesN<32>>(&key);
    if result.is_some() {
        bump_persistent(env, &key);
    }
    result
}
