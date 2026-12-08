/// Test suite for the Verifiable Credential Registry.
///
/// Each test is documented with what it covers.  Tests use `soroban-sdk`'s
/// testutils environment for deterministic ledger time and mock authentication.
#[cfg(test)]
mod tests {
    use soroban_sdk::{
        testutils::{Address as _, Ledger},
        vec, Address, BytesN, Env, String, Vec,
    };

    use crate::{
        errors::ContractError,
        types::{CredentialStatus, IssueRequest, IssuerStatus},
        CredentialRegistry, CredentialRegistryClient, MAX_BATCH_SIZE,
    };

    // ─── Test helpers ─────────────────────────────────────────────────────

    /// Create a fresh environment and register the contract.
    fn setup() -> (Env, CredentialRegistryClient<'static>) {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register(CredentialRegistry, ());
        let client = CredentialRegistryClient::new(&env, &contract_id);
        (env, client)
    }

    /// Set up with an initialised contract and a default admin.
    fn setup_initialized() -> (Env, CredentialRegistryClient<'static>, Address) {
        let (env, client) = setup();
        let admin = Address::generate(&env);
        client.initialize(&admin);
        (env, client, admin)
    }

    /// Set up and register+approve an issuer.
    fn setup_with_issuer() -> (
        Env,
        CredentialRegistryClient<'static>,
        Address, // admin
        Address, // issuer
    ) {
        let (env, client, admin) = setup_initialized();
        let issuer = Address::generate(&env);
        let meta_hash: BytesN<32> = BytesN::from_array(&env, &[1u8; 32]);
        client.register_issuer(&issuer, &String::from_str(&env, "Acme University"), &meta_hash);
        client.approve_issuer(&issuer);
        (env, client, admin, issuer)
    }

    /// Register a schema and return its ID (always 0 on a fresh contract).
    fn register_degree_schema(env: &Env, client: &CredentialRegistryClient) -> u32 {
        client.register_schema(&String::from_str(env, "degree"), &1u32)
    }

    /// Build a non-zero credential hash from a seed byte.
    fn hash(env: &Env, seed: u8) -> BytesN<32> {
        BytesN::from_array(env, &[seed; 32])
    }

    /// Assert that a try_* result is a contract error with the given code.
    /// In soroban-sdk v30 try_* returns Result<Result<T, ConversionError>, Result<ContractError, InvokeError>>.
    /// Contract errors surface as Err(Ok(ContractError::Xxx)).
    macro_rules! assert_contract_err {
        ($result:expr, $expected:expr) => {
            match $result {
                Err(Ok(e)) => assert_eq!(e, $expected, "unexpected contract error"),
                other => panic!("expected Err(Ok({:?})), got {:?}", $expected, other),
            }
        };
    }

    // ─── 1. Happy path ────────────────────────────────────────────────────

    #[test]
    fn test_happy_path_issue_and_verify_valid() {
        let (env, client, _admin, issuer) = setup_with_issuer();
        let schema_id = register_degree_schema(&env, &client);
        let holder = Address::generate(&env);
        let cred_hash = hash(&env, 42);

        let cred_id = client.issue_credential(&issuer, &holder, &cred_hash, &schema_id, &None);

        let result = client.verify_credential(&cred_id);
        assert!(result.is_valid, "newly issued credential should be valid");
        assert!(result.exists);
        assert_eq!(result.credential_status, CredentialStatus::Valid);
        assert_eq!(result.issuer_status, IssuerStatus::Approved);
        assert!(!result.is_expired);
        assert_eq!(result.issuer, Some(issuer));
        assert_eq!(result.schema_id, schema_id);
    }

    // ─── 2. Unapproved issuer cannot issue ────────────────────────────────

    #[test]
    fn test_pending_issuer_cannot_issue() {
        let (env, client, _admin) = setup_initialized();
        let issuer = Address::generate(&env);
        let meta_hash = hash(&env, 1);
        // Register but do NOT approve.
        client.register_issuer(&issuer, &String::from_str(&env, "Pending U"), &meta_hash);

        let schema_id = register_degree_schema(&env, &client);
        let holder = Address::generate(&env);
        let result =
            client.try_issue_credential(&issuer, &holder, &hash(&env, 10), &schema_id, &None);
        assert_contract_err!(result, ContractError::NotApprovedIssuer);
    }

    #[test]
    fn test_suspended_issuer_cannot_issue() {
        let (env, client, _admin, issuer) = setup_with_issuer();
        let schema_id = register_degree_schema(&env, &client);
        client.suspend_issuer(&issuer);

        let holder = Address::generate(&env);
        let result =
            client.try_issue_credential(&issuer, &holder, &hash(&env, 20), &schema_id, &None);
        assert_contract_err!(result, ContractError::NotApprovedIssuer);
    }

    #[test]
    fn test_removed_issuer_cannot_issue() {
        let (env, client, _admin, issuer) = setup_with_issuer();
        let schema_id = register_degree_schema(&env, &client);
        client.remove_issuer(&issuer);

        let holder = Address::generate(&env);
        let result =
            client.try_issue_credential(&issuer, &holder, &hash(&env, 21), &schema_id, &None);
        assert_contract_err!(result, ContractError::NotApprovedIssuer);
    }

    // ─── 3. Revocation ────────────────────────────────────────────────────

    #[test]
    fn test_revoke_shows_revoked_in_verify() {
        let (env, client, _admin, issuer) = setup_with_issuer();
        let schema_id = register_degree_schema(&env, &client);
        let holder = Address::generate(&env);
        let cred_id =
            client.issue_credential(&issuer, &holder, &hash(&env, 50), &schema_id, &None);

        client.revoke_credential(&issuer, &cred_id, &1u32);

        let result = client.verify_credential(&cred_id);
        assert!(!result.is_valid);
        assert_eq!(result.credential_status, CredentialStatus::Revoked);

        // Retrieve full record to check audit fields.
        let record = client.get_credential(&cred_id).unwrap();
        assert!(record.revoked_at.is_some());
        assert_eq!(record.revocation_reason_code, Some(1u32));
    }

    #[test]
    fn test_only_original_issuer_can_revoke() {
        let (env, client, _admin, issuer) = setup_with_issuer();
        let schema_id = register_degree_schema(&env, &client);
        let holder = Address::generate(&env);
        let cred_id =
            client.issue_credential(&issuer, &holder, &hash(&env, 51), &schema_id, &None);

        // Register a second, different issuer.
        let issuer2 = Address::generate(&env);
        client.register_issuer(&issuer2, &String::from_str(&env, "Other U"), &hash(&env, 2));
        client.approve_issuer(&issuer2);

        let result = client.try_revoke_credential(&issuer2, &cred_id, &1u32);
        assert_contract_err!(result, ContractError::NotOriginalIssuer);
    }

    #[test]
    fn test_double_revocation_rejected() {
        let (env, client, _admin, issuer) = setup_with_issuer();
        let schema_id = register_degree_schema(&env, &client);
        let holder = Address::generate(&env);
        let cred_id =
            client.issue_credential(&issuer, &holder, &hash(&env, 52), &schema_id, &None);

        client.revoke_credential(&issuer, &cred_id, &0u32);
        let result = client.try_revoke_credential(&issuer, &cred_id, &0u32);
        assert_contract_err!(result, ContractError::AlreadyRevoked);
    }

    // ─── 4. Expiry ────────────────────────────────────────────────────────

    #[test]
    fn test_expired_credential_is_invalid() {
        let (env, client, _admin, issuer) = setup_with_issuer();
        let schema_id = register_degree_schema(&env, &client);
        let holder = Address::generate(&env);

        // Set the ledger time to t=1000.
        env.ledger().set_timestamp(1000);
        let expires_at: u64 = 2000;

        let cred_id = client.issue_credential(
            &issuer,
            &holder,
            &hash(&env, 60),
            &schema_id,
            &Some(expires_at),
        );

        // Before expiry: valid.
        env.ledger().set_timestamp(1999);
        let result = client.verify_credential(&cred_id);
        assert!(result.is_valid, "should be valid before expiry");
        assert!(!result.is_expired);

        // At and after expiry: invalid.
        env.ledger().set_timestamp(2000);
        let result = client.verify_credential(&cred_id);
        assert!(!result.is_valid, "should be invalid at expiry timestamp");
        assert!(result.is_expired);

        env.ledger().set_timestamp(9999);
        let result = client.verify_credential(&cred_id);
        assert!(!result.is_valid, "should be invalid well after expiry");
    }

    #[test]
    fn test_expires_at_before_issued_at_rejected() {
        let (env, client, _admin, issuer) = setup_with_issuer();
        let schema_id = register_degree_schema(&env, &client);
        env.ledger().set_timestamp(5000);
        let holder = Address::generate(&env);

        let result = client.try_issue_credential(
            &issuer,
            &holder,
            &hash(&env, 61),
            &schema_id,
            &Some(4999u64), // before current time
        );
        assert_contract_err!(result, ContractError::InvalidExpiry);
    }

    // ─── 5. Suspend and reinstate a credential ────────────────────────────

    #[test]
    fn test_suspend_and_reinstate() {
        let (env, client, _admin, issuer) = setup_with_issuer();
        let schema_id = register_degree_schema(&env, &client);
        let holder = Address::generate(&env);
        let cred_id =
            client.issue_credential(&issuer, &holder, &hash(&env, 70), &schema_id, &None);

        // Suspend.
        client.suspend_credential(&issuer, &cred_id);
        let result = client.verify_credential(&cred_id);
        assert!(!result.is_valid, "suspended credential should not be valid");
        assert_eq!(result.credential_status, CredentialStatus::Suspended);

        // Reinstate.
        client.reinstate_credential(&issuer, &cred_id);
        let result = client.verify_credential(&cred_id);
        assert!(result.is_valid, "reinstated credential should be valid");
        assert_eq!(result.credential_status, CredentialStatus::Valid);
    }

    #[test]
    fn test_reinstate_non_suspended_fails() {
        let (env, client, _admin, issuer) = setup_with_issuer();
        let schema_id = register_degree_schema(&env, &client);
        let holder = Address::generate(&env);
        let cred_id =
            client.issue_credential(&issuer, &holder, &hash(&env, 71), &schema_id, &None);

        let result = client.try_reinstate_credential(&issuer, &cred_id);
        assert_contract_err!(result, ContractError::NotSuspended);
    }

    #[test]
    fn test_suspend_twice_rejected() {
        let (env, client, _admin, issuer) = setup_with_issuer();
        let schema_id = register_degree_schema(&env, &client);
        let holder = Address::generate(&env);
        let cred_id =
            client.issue_credential(&issuer, &holder, &hash(&env, 72), &schema_id, &None);

        client.suspend_credential(&issuer, &cred_id);
        let result = client.try_suspend_credential(&issuer, &cred_id);
        assert_contract_err!(result, ContractError::AlreadySuspended);
    }

    // ─── 6. Reissue and supersede chain ───────────────────────────────────

    #[test]
    fn test_reissue_supersedes_old_and_new_is_valid() {
        let (env, client, _admin, issuer) = setup_with_issuer();
        let schema_id = register_degree_schema(&env, &client);
        let holder = Address::generate(&env);
        let old_hash = hash(&env, 80);
        let old_id = client.issue_credential(&issuer, &holder, &old_hash, &schema_id, &None);

        let new_hash = hash(&env, 81);
        let new_id = client.reissue_credential(&issuer, &old_id, &new_hash, &None);

        // Old credential is superseded.
        let old_result = client.verify_credential(&old_id);
        assert!(!old_result.is_valid);
        assert_eq!(old_result.credential_status, CredentialStatus::Superseded);

        // New credential is valid.
        let new_result = client.verify_credential(&new_id);
        assert!(new_result.is_valid);

        // Link is set.
        let old_record = client.get_credential(&old_id).unwrap();
        assert_eq!(old_record.superseded_by, Some(new_id.clone()));

        // Cannot reissue an already-superseded credential.
        let err = client.try_reissue_credential(&issuer, &old_id, &hash(&env, 82), &None);
        assert_contract_err!(err, ContractError::AlreadySuperseded);
    }

    #[test]
    fn test_reissue_chain_three_generations() {
        let (env, client, _admin, issuer) = setup_with_issuer();
        let schema_id = register_degree_schema(&env, &client);
        let holder = Address::generate(&env);

        let id1 = client.issue_credential(&issuer, &holder, &hash(&env, 90), &schema_id, &None);
        let id2 = client.reissue_credential(&issuer, &id1, &hash(&env, 91), &None);
        let id3 = client.reissue_credential(&issuer, &id2, &hash(&env, 92), &None);

        assert!(!client.verify_credential(&id1).is_valid);
        assert!(!client.verify_credential(&id2).is_valid);
        assert!(client.verify_credential(&id3).is_valid);
    }

    // ─── 7. Duplicate issuance rejected ───────────────────────────────────

    #[test]
    fn test_duplicate_credential_rejected() {
        let (env, client, _admin, issuer) = setup_with_issuer();
        let schema_id = register_degree_schema(&env, &client);
        let holder = Address::generate(&env);
        let cred_hash = hash(&env, 100);

        client.issue_credential(&issuer, &holder, &cred_hash, &schema_id, &None);

        let result =
            client.try_issue_credential(&issuer, &holder, &cred_hash, &schema_id, &None);
        assert_contract_err!(result, ContractError::DuplicateCredential);
    }

    #[test]
    fn test_same_hash_different_holder_is_allowed() {
        // Same document hash may be issued to two different holders
        // (e.g. a form used by many students).
        let (env, client, _admin, issuer) = setup_with_issuer();
        let schema_id = register_degree_schema(&env, &client);
        let cred_hash = hash(&env, 101);

        let holder1 = Address::generate(&env);
        let holder2 = Address::generate(&env);

        client.issue_credential(&issuer, &holder1, &cred_hash, &schema_id, &None);
        client.issue_credential(&issuer, &holder2, &cred_hash, &schema_id, &None);
    }

    // ─── 8. Batch issue ───────────────────────────────────────────────────

    #[test]
    fn test_batch_issue_happy_path() {
        let (env, client, _admin, issuer) = setup_with_issuer();
        let schema_id = register_degree_schema(&env, &client);

        let mut requests: Vec<IssueRequest> = Vec::new(&env);
        for i in 0u8..5 {
            requests.push_back(IssueRequest {
                holder: Address::generate(&env),
                credential_hash: hash(&env, 110 + i),
                schema_id,
                expires_at: None,
            });
        }

        let ids = client.batch_issue(&issuer, &requests);
        assert_eq!(ids.len(), 5);

        // All issued credentials should be valid.
        for id in ids.iter() {
            assert!(client.verify_credential(&id).is_valid);
        }
    }

    #[test]
    fn test_batch_issue_exceeds_max_size() {
        let (env, client, _admin, issuer) = setup_with_issuer();
        let schema_id = register_degree_schema(&env, &client);

        let mut requests: Vec<IssueRequest> = Vec::new(&env);
        for i in 0u32..(MAX_BATCH_SIZE + 1) {
            requests.push_back(IssueRequest {
                holder: Address::generate(&env),
                credential_hash: hash(&env, (i % 255) as u8),
                schema_id,
                expires_at: None,
            });
        }

        let result = client.try_batch_issue(&issuer, &requests);
        assert_contract_err!(result, ContractError::BatchTooLarge);
    }

    #[test]
    fn test_batch_issue_fails_atomically_on_duplicate() {
        let (env, client, _admin, issuer) = setup_with_issuer();
        let schema_id = register_degree_schema(&env, &client);
        let holder = Address::generate(&env);
        let dup_hash = hash(&env, 120);

        // Issue the duplicate beforehand.
        client.issue_credential(&issuer, &holder, &dup_hash, &schema_id, &None);

        // Batch that includes the duplicate should fail entirely.
        let requests: Vec<IssueRequest> = vec![
            &env,
            IssueRequest {
                holder: Address::generate(&env),
                credential_hash: hash(&env, 121),
                schema_id,
                expires_at: None,
            },
            IssueRequest {
                holder: holder.clone(),
                credential_hash: dup_hash,
                schema_id,
                expires_at: None,
            },
        ];
        let result = client.try_batch_issue(&issuer, &requests);
        assert_contract_err!(result, ContractError::DuplicateCredential);
    }

    // ─── 9. Pagination ────────────────────────────────────────────────────

    #[test]
    fn test_credentials_by_holder_pagination() {
        let (env, client, _admin, issuer) = setup_with_issuer();
        let schema_id = register_degree_schema(&env, &client);
        let holder = Address::generate(&env);

        // Issue 10 credentials to the same holder.
        let mut all_ids = Vec::new(&env);
        for i in 0u8..10 {
            let id = client.issue_credential(
                &issuer,
                &holder,
                &hash(&env, 130 + i),
                &schema_id,
                &None,
            );
            all_ids.push_back(id);
        }

        // Page 1: positions 0–4.
        let page1 = client.credentials_by_holder(&holder, &0u64, &5u32);
        assert_eq!(page1.len(), 5);

        // Page 2: positions 5–9.
        let page2 = client.credentials_by_holder(&holder, &5u64, &5u32);
        assert_eq!(page2.len(), 5);

        // Page 3: beyond the end.
        let page3 = client.credentials_by_holder(&holder, &10u64, &5u32);
        assert_eq!(page3.len(), 0);

        // Ensure pages don't overlap.
        for id in page1.iter() {
            assert!(!page2.contains(&id));
        }
    }

    #[test]
    fn test_credentials_by_issuer_pagination() {
        let (env, client, _admin, issuer) = setup_with_issuer();
        let schema_id = register_degree_schema(&env, &client);

        for i in 0u8..7 {
            let holder = Address::generate(&env);
            client.issue_credential(&issuer, &holder, &hash(&env, 140 + i), &schema_id, &None);
        }

        let page = client.credentials_by_issuer(&issuer, &0u64, &10u32);
        assert_eq!(page.len(), 7);

        let page_limited = client.credentials_by_issuer(&issuer, &0u64, &3u32);
        assert_eq!(page_limited.len(), 3);
    }

    // ─── 10. Unauthorized callers ─────────────────────────────────────────

    #[test]
    fn test_unauthorized_initialize_twice() {
        let (env, client, _admin) = setup_initialized();
        let other = Address::generate(&env);
        let result = client.try_initialize(&other);
        assert_contract_err!(result, ContractError::AlreadyInitialized);
    }

    #[test]
    fn test_non_admin_cannot_register_issuer() {
        // Disable mock_all_auths and use explicit MockAuth instead.
        let env = Env::default();
        let contract_id = env.register(CredentialRegistry, ());
        let client = CredentialRegistryClient::new(&env, &contract_id);

        let admin = Address::generate(&env);

        // Initialize with admin using mock auth.
        env.mock_all_auths();
        client.initialize(&admin);

        // Disable all auth mocking — the admin's require_auth() will now fail.
        env.set_auths(&[]);
        let issuer = Address::generate(&env);
        let result = client.try_register_issuer(
            &issuer,
            &String::from_str(&env, "Bad Actor U"),
            &BytesN::from_array(&env, &[9u8; 32]),
        );
        assert!(result.is_err(), "non-admin should not be able to register issuer");
    }

    #[test]
    fn test_non_issuer_cannot_revoke() {
        let (env, client, _admin, issuer) = setup_with_issuer();
        let schema_id = register_degree_schema(&env, &client);
        let holder = Address::generate(&env);
        let cred_id =
            client.issue_credential(&issuer, &holder, &hash(&env, 150), &schema_id, &None);

        // A random address tries to revoke.
        let attacker = Address::generate(&env);
        let result = client.try_revoke_credential(&attacker, &cred_id, &1u32);
        assert_contract_err!(result, ContractError::NotOriginalIssuer);
    }

    // ─── 11. Issuer suspension effect on existing credentials ─────────────

    #[test]
    fn test_suspended_issuer_invalidates_existing_credentials() {
        let (env, client, _admin, issuer) = setup_with_issuer();
        let schema_id = register_degree_schema(&env, &client);
        let holder = Address::generate(&env);
        let cred_id =
            client.issue_credential(&issuer, &holder, &hash(&env, 160), &schema_id, &None);

        // Credential is valid before suspension.
        assert!(client.verify_credential(&cred_id).is_valid);

        // Suspend the issuer.
        client.suspend_issuer(&issuer);

        // Credential is now invalid.
        let result = client.verify_credential(&cred_id);
        assert!(!result.is_valid);
        assert_eq!(result.issuer_status, IssuerStatus::Suspended);
        // The credential record itself is still Valid; the invalidity comes from the issuer.
        assert_eq!(result.credential_status, CredentialStatus::Valid);

        // Re-approve the issuer restores validity.
        client.approve_issuer(&issuer);
        let result = client.verify_credential(&cred_id);
        assert!(result.is_valid);
    }

    #[test]
    fn test_removed_issuer_invalidates_all_credentials() {
        let (env, client, _admin, issuer) = setup_with_issuer();
        let schema_id = register_degree_schema(&env, &client);
        let holder = Address::generate(&env);
        let cred_id =
            client.issue_credential(&issuer, &holder, &hash(&env, 161), &schema_id, &None);

        client.remove_issuer(&issuer);

        let result = client.verify_credential(&cred_id);
        assert!(!result.is_valid);
        assert_eq!(result.issuer_status, IssuerStatus::Removed);
    }

    // ─── 12. Invalid inputs and non-existent credential ──────────────────

    #[test]
    fn test_verify_nonexistent_credential_returns_not_found_result() {
        let (env, client, _admin, _issuer) = setup_with_issuer();
        let fake_id = hash(&env, 200);
        let result = client.verify_credential(&fake_id);
        assert!(!result.exists);
        assert!(!result.is_valid);
    }

    #[test]
    fn test_zero_hash_rejected_on_issue() {
        let (env, client, _admin, issuer) = setup_with_issuer();
        let schema_id = register_degree_schema(&env, &client);
        let holder = Address::generate(&env);
        let zero_hash = BytesN::from_array(&env, &[0u8; 32]);

        let result =
            client.try_issue_credential(&issuer, &holder, &zero_hash, &schema_id, &None);
        assert_contract_err!(result, ContractError::ZeroHash);
    }

    #[test]
    fn test_invalid_schema_id_rejected() {
        let (env, client, _admin, issuer) = setup_with_issuer();
        let holder = Address::generate(&env);
        // Schema 999 does not exist.
        let result =
            client.try_issue_credential(&issuer, &holder, &hash(&env, 201), &999u32, &None);
        assert_contract_err!(result, ContractError::InvalidSchemaId);
    }

    #[test]
    fn test_revoke_nonexistent_credential() {
        let (env, client, _admin, issuer) = setup_with_issuer();
        let fake_id = hash(&env, 202);
        let result = client.try_revoke_credential(&issuer, &fake_id, &0u32);
        assert_contract_err!(result, ContractError::CredentialNotFound);
    }

    #[test]
    fn test_register_issuer_twice_rejected() {
        let (env, client, _admin, issuer) = setup_with_issuer();
        let result = client.try_register_issuer(
            &issuer,
            &String::from_str(&env, "Duplicate U"),
            &hash(&env, 203),
        );
        assert_contract_err!(result, ContractError::IssuerAlreadyRegistered);
    }

    #[test]
    fn test_approve_nonexistent_issuer_rejected() {
        let (env, client, _admin) = setup_initialized();
        let fake_issuer = Address::generate(&env);
        let result = client.try_approve_issuer(&fake_issuer);
        assert_contract_err!(result, ContractError::IssuerNotFound);
    }

    #[test]
    fn test_zero_hash_rejected_on_register_issuer() {
        let (env, client, _admin) = setup_initialized();
        let issuer = Address::generate(&env);
        let zero = BytesN::from_array(&env, &[0u8; 32]);
        let result = client.try_register_issuer(
            &issuer,
            &String::from_str(&env, "Zero Hash U"),
            &zero,
        );
        assert_contract_err!(result, ContractError::ZeroHash);
    }

    // ─── 13. verify_hash ─────────────────────────────────────────────────

    #[test]
    fn test_verify_hash_lookup() {
        let (env, client, _admin, issuer) = setup_with_issuer();
        let schema_id = register_degree_schema(&env, &client);
        let holder = Address::generate(&env);
        let cred_hash = hash(&env, 210);

        let cred_id = client.issue_credential(&issuer, &holder, &cred_hash, &schema_id, &None);

        let found = client.verify_hash(&cred_hash);
        assert_eq!(found, Some(cred_id));

        let not_found = client.verify_hash(&hash(&env, 211));
        assert_eq!(not_found, None);
    }

    // ─── 14. get_issuer / get_schema / get_credential ────────────────────

    #[test]
    fn test_read_accessors() {
        let (env, client, _admin, issuer) = setup_with_issuer();
        let schema_id = register_degree_schema(&env, &client);
        let holder = Address::generate(&env);
        let cred_id =
            client.issue_credential(&issuer, &holder, &hash(&env, 220), &schema_id, &None);

        let issuer_record = client.get_issuer(&issuer).unwrap();
        assert_eq!(issuer_record.address, issuer);
        assert_eq!(issuer_record.status, IssuerStatus::Approved);

        let schema = client.get_schema(&schema_id).unwrap();
        assert_eq!(schema.id, schema_id);

        let cred = client.get_credential(&cred_id).unwrap();
        assert_eq!(cred.issuer, issuer);
        assert_eq!(cred.holder, holder);
        assert_eq!(cred.status, CredentialStatus::Valid);

        // Non-existent.
        assert!(client.get_credential(&hash(&env, 221)).is_none());
        assert!(client.get_issuer(&Address::generate(&env)).is_none());
        assert!(client.get_schema(&9999u32).is_none());
    }

    // ─── 15. Schema management ───────────────────────────────────────────

    #[test]
    fn test_multiple_schemas() {
        let (env, client, _admin) = setup_initialized();
        let s0 = client.register_schema(&String::from_str(&env, "degree"), &1u32);
        let s1 = client.register_schema(&String::from_str(&env, "certificate"), &1u32);
        let s2 = client.register_schema(&String::from_str(&env, "transcript"), &2u32);

        assert_eq!(s0, 0);
        assert_eq!(s1, 1);
        assert_eq!(s2, 2);
    }

    // ─── 16. Verification tokens (stretch goal) ──────────────────────────

    #[test]
    fn test_verification_token_happy_path() {
        let (env, client, _admin, issuer) = setup_with_issuer();
        let schema_id = register_degree_schema(&env, &client);
        let holder = Address::generate(&env);
        let cred_id =
            client.issue_credential(&issuer, &holder, &hash(&env, 230), &schema_id, &None);

        let verifier = Address::generate(&env);
        env.ledger().set_timestamp(1000);

        let token_hash = hash(&env, 231);
        let expires_at: u64 = 2000;
        client.create_verification_token(&holder, &cred_id, &verifier, &expires_at, &token_hash);

        // Verifier checks the token before expiry.
        env.ledger().set_timestamp(1500);
        let result = client.check_verification_token(&verifier, &token_hash);
        assert!(result.is_valid);
        assert!(result.exists);
    }

    #[test]
    fn test_verification_token_expired() {
        let (env, client, _admin, issuer) = setup_with_issuer();
        let schema_id = register_degree_schema(&env, &client);
        let holder = Address::generate(&env);
        let cred_id =
            client.issue_credential(&issuer, &holder, &hash(&env, 240), &schema_id, &None);
        let verifier = Address::generate(&env);

        env.ledger().set_timestamp(1000);
        let token_hash = hash(&env, 241);
        client.create_verification_token(&holder, &cred_id, &verifier, &1500u64, &token_hash);

        // Check after expiry.
        env.ledger().set_timestamp(1500);
        let result = client.try_check_verification_token(&verifier, &token_hash);
        assert_contract_err!(result, ContractError::TokenExpired);
    }

    #[test]
    fn test_verification_token_wrong_verifier() {
        let (env, client, _admin, issuer) = setup_with_issuer();
        let schema_id = register_degree_schema(&env, &client);
        let holder = Address::generate(&env);
        let cred_id =
            client.issue_credential(&issuer, &holder, &hash(&env, 250), &schema_id, &None);
        let verifier = Address::generate(&env);
        let wrong_verifier = Address::generate(&env);

        env.ledger().set_timestamp(1000);
        let token_hash = hash(&env, 251);
        client.create_verification_token(&holder, &cred_id, &verifier, &5000u64, &token_hash);

        let result = client.try_check_verification_token(&wrong_verifier, &token_hash);
        assert_contract_err!(result, ContractError::InvalidVerificationToken);
    }

    #[test]
    fn test_non_holder_cannot_create_token() {
        let (env, client, _admin, issuer) = setup_with_issuer();
        let schema_id = register_degree_schema(&env, &client);
        let holder = Address::generate(&env);
        let cred_id =
            client.issue_credential(&issuer, &holder, &hash(&env, 60), &schema_id, &None);

        let attacker = Address::generate(&env);
        let verifier = Address::generate(&env);
        let result = client.try_create_verification_token(
            &attacker,
            &cred_id,
            &verifier,
            &5000u64,
            &hash(&env, 61),
        );
        assert_contract_err!(result, ContractError::NotHolder);
    }

    // ─── 17. Suspended credential can still be revoked ───────────────────

    #[test]
    fn test_suspended_credential_can_be_revoked() {
        let (env, client, _admin, issuer) = setup_with_issuer();
        let schema_id = register_degree_schema(&env, &client);
        let holder = Address::generate(&env);
        let cred_id =
            client.issue_credential(&issuer, &holder, &hash(&env, 70), &schema_id, &None);

        client.suspend_credential(&issuer, &cred_id);
        // Revocation of a suspended credential should succeed (overrides suspension).
        client.revoke_credential(&issuer, &cred_id, &2u32);

        let result = client.verify_credential(&cred_id);
        assert_eq!(result.credential_status, CredentialStatus::Revoked);
    }

    // ─── 18. Empty batch returns empty vec ───────────────────────────────

    #[test]
    fn test_batch_issue_empty() {
        let (_env, client, _admin, _issuer) = setup_with_issuer();
        let empty: Vec<IssueRequest> = Vec::new(&_env);
        let ids = client.batch_issue(&_issuer, &empty);
        assert_eq!(ids.len(), 0);
    }

    // ─── 19. Issuer status duplicate transition rejected ─────────────────

    #[test]
    fn test_issuer_status_duplicate_transition_rejected() {
        let (env, client, _admin, issuer) = setup_with_issuer();
        // Already Approved — approving again should fail.
        let result = client.try_approve_issuer(&issuer);
        assert_contract_err!(result, ContractError::IssuerAlreadyInStatus);
    }
}
