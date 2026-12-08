/// Contract event definitions for the Verifiable Credential Registry.
///
/// Each event type uses `#[contractevent]` (soroban-sdk v30+), which derives
/// the proper XDR encoding and includes the events in the contract spec so
/// off-chain indexers can generate typed bindings.
///
/// Convention:
/// - Fields marked `#[topic]` appear in the event topic list (indexed by nodes).
/// - Remaining fields appear in the event data payload.
/// - The first fixed topic is always the struct name in lower_snake_case
///   (automatically inserted by the macro), so e.g. `IssuerRegistered`
///   produces the topic string `"issuer_registered"`.
///
/// Event names are stable — do not rename structs once deployed.
use soroban_sdk::{contractevent, Address, BytesN, Env, String};

// ─── Issuer events ────────────────────────────────────────────────────────────

/// Emitted when a new issuer is added to the registry (status = Pending).
#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IssuerRegistered {
    #[topic]
    pub issuer: Address,
}

/// Emitted whenever an issuer's status changes (Approved / Suspended / Removed).
/// `new_status`: 0=Pending, 1=Approved, 2=Suspended, 3=Removed.
#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IssuerStatusChanged {
    #[topic]
    pub issuer: Address,
    pub new_status: u32,
}

// ─── Schema events ────────────────────────────────────────────────────────────

/// Emitted when a new credential schema is registered.
#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SchemaRegistered {
    #[topic]
    pub schema_id: u32,
    pub name: String,
}

// ─── Credential events ────────────────────────────────────────────────────────

/// Emitted when a credential is issued.
#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CredentialIssued {
    #[topic]
    pub credential_id: BytesN<32>,
    pub issuer: Address,
    pub holder: Address,
}

/// Emitted when a credential is permanently revoked.
#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CredentialRevoked {
    #[topic]
    pub credential_id: BytesN<32>,
    pub reason_code: u32,
}

/// Emitted when a credential is temporarily suspended.
#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CredentialSuspended {
    #[topic]
    pub credential_id: BytesN<32>,
}

/// Emitted when a suspended credential is reinstated to Valid.
#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CredentialReinstated {
    #[topic]
    pub credential_id: BytesN<32>,
}

/// Emitted when a credential is superseded by a reissue.
#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CredentialSuperseded {
    #[topic]
    pub old_id: BytesN<32>,
    pub new_id: BytesN<32>,
}

// ─── Verification token events ───────────────────────────────────────────────

/// Emitted when a holder creates a time-limited verification token.
#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TokenCreated {
    #[topic]
    pub credential_id: BytesN<32>,
    pub verifier: Address,
}

// ─── Emission helpers ─────────────────────────────────────────────────────────
// Thin wrappers so call-sites in lib.rs stay readable.

pub fn issuer_registered(env: &Env, issuer: &Address) {
    IssuerRegistered { issuer: issuer.clone() }.publish(env);
}

pub fn issuer_status_changed(env: &Env, issuer: &Address, new_status: u32) {
    IssuerStatusChanged { issuer: issuer.clone(), new_status }.publish(env);
}

pub fn schema_registered(env: &Env, schema_id: u32, name: &String) {
    SchemaRegistered { schema_id, name: name.clone() }.publish(env);
}

pub fn credential_issued(
    env: &Env,
    credential_id: &BytesN<32>,
    issuer: &Address,
    holder: &Address,
) {
    CredentialIssued {
        credential_id: credential_id.clone(),
        issuer: issuer.clone(),
        holder: holder.clone(),
    }
    .publish(env);
}

pub fn credential_revoked(env: &Env, credential_id: &BytesN<32>, reason_code: u32) {
    CredentialRevoked { credential_id: credential_id.clone(), reason_code }.publish(env);
}

pub fn credential_suspended(env: &Env, credential_id: &BytesN<32>) {
    CredentialSuspended { credential_id: credential_id.clone() }.publish(env);
}

pub fn credential_reinstated(env: &Env, credential_id: &BytesN<32>) {
    CredentialReinstated { credential_id: credential_id.clone() }.publish(env);
}

pub fn credential_superseded(env: &Env, old_id: &BytesN<32>, new_id: &BytesN<32>) {
    CredentialSuperseded { old_id: old_id.clone(), new_id: new_id.clone() }.publish(env);
}

pub fn token_created(env: &Env, credential_id: &BytesN<32>, verifier: &Address) {
    TokenCreated { credential_id: credential_id.clone(), verifier: verifier.clone() }.publish(env);
}

// ─── Status code helpers ──────────────────────────────────────────────────────

use crate::types::IssuerStatus;

pub fn issuer_status_code(s: &IssuerStatus) -> u32 {
    match s {
        IssuerStatus::Pending   => 0,
        IssuerStatus::Approved  => 1,
        IssuerStatus::Suspended => 2,
        IssuerStatus::Removed   => 3,
    }
}
