pub mod endorsed;
pub mod executor;
pub mod mempool;
pub mod mvcc;
pub mod parallel;
pub mod prevalidate;
pub mod proposal;
pub mod rwset;
pub mod value;

use crate::identity::{
    civil_anchor, credential_ops, issuer_keys, operations, recovery_commitment, status_lists,
    vault_entries,
};
use crate::storage::errors::{StorageError, StorageResult};
use crate::storage::traits::{BlockStore, Transaction, TxPayload};

pub fn apply_tx_payload(store: &dyn BlockStore, tx: &Transaction) -> StorageResult<()> {
    match &tx.payload {
        Some(TxPayload::RegisterIdentity {
            record,
            owner_signature,
            secondary_signature,
        }) => {
            operations::require_registration_time(record, tx.timestamp)?;
            operations::apply_register(
                store,
                record,
                owner_signature
                    .as_deref()
                    .map(|owner| operations::OwnerSignatures {
                        owner,
                        secondary: secondary_signature.as_deref(),
                    })
                    .as_ref(),
            )
        }
        Some(TxPayload::RevokeIdentity {
            did,
            revoked_at,
            owner_signature,
            secondary_signature,
        }) => operations::apply_revoke(
            store,
            did,
            *revoked_at,
            &operations::OwnerSignatures {
                owner: owner_signature,
                secondary: secondary_signature.as_deref(),
            },
        ),
        Some(TxPayload::UpgradeIdentity {
            did,
            secondary_key,
            upgraded_at,
            owner_signature,
            secondary_signature,
        }) => operations::apply_upgrade(
            store,
            &operations::UpgradeRequest {
                did,
                secondary_key,
                signatures: operations::OwnerSignatures {
                    owner: owner_signature,
                    secondary: Some(secondary_signature),
                },
            },
            *upgraded_at,
        ),
        Some(TxPayload::RotateIdentity {
            did,
            new_public_key,
            recovery_public_key,
            new_recovery_commitment,
            rotated_at,
            recovery_signature,
            new_key_signature,
            new_secondary_key,
            current_secondary_signature,
            new_secondary_signature,
        }) => operations::apply_rotate(
            store,
            &operations::RotateRequest {
                did,
                new_public_key,
                recovery_public_key,
                new_recovery_commitment,
                recovery_signature,
                new_key_signature,
                new_secondary_key: new_secondary_key.as_ref(),
                current_secondary_signature: current_secondary_signature.as_deref(),
                new_secondary_signature: new_secondary_signature.as_deref(),
            },
            *rotated_at,
        ),
        Some(TxPayload::AddVaultEntry {
            did,
            entry,
            owner_signature,
            secondary_signature,
        }) => vault_entries::apply_add_vault_entry(
            store,
            &vault_entries::AddVaultEntryRequest {
                did,
                entry,
                owner_signature,
                secondary_signature: secondary_signature.as_deref(),
            },
        ),
        Some(TxPayload::RevokeVaultEntry {
            did,
            entry_id,
            revoked_at,
            owner_signature,
            secondary_signature,
        }) => vault_entries::apply_revoke_vault_entry(
            store,
            &vault_entries::RevokeVaultEntryRequest {
                did,
                entry_id,
                revoked_at: *revoked_at,
                owner_signature,
                secondary_signature: secondary_signature.as_deref(),
            },
        ),
        Some(TxPayload::CommitRecoveryKey {
            did,
            recovery_commitment,
            committed_at,
            owner_signature,
            secondary_signature,
        }) => recovery_commitment::apply_commit_recovery(
            store,
            &recovery_commitment::CommitRecoveryRequest {
                did,
                recovery_commitment,
                owner_signature,
                secondary_signature: secondary_signature.as_deref(),
            },
            *committed_at,
        ),
        Some(TxPayload::BindCivilAnchor {
            did,
            anchor,
            replaces,
            bound_at,
            issuer_did,
            issuer_signature,
            owner_signature,
        }) => civil_anchor::apply_bind_civil_anchor(
            store,
            &civil_anchor::BindCivilAnchorRequest {
                did,
                issuer_did,
                anchor,
                replaces: replaces.as_deref(),
                issuer_signature,
                owner_signature,
            },
            *bound_at,
        ),
        Some(TxPayload::Notarize { entry }) => {
            crate::signature::notarization::apply_notarization(store, entry)
        }
        Some(TxPayload::TransferOwnership { transfer }) => {
            crate::signature::notarization::apply_ownership_transfer(store, transfer)
        }
        Some(TxPayload::DeployContract { contract }) => {
            crate::lexchain::engine::apply_deploy(store, contract)
        }
        Some(TxPayload::SignContract {
            contract_id,
            envelope,
        }) => crate::lexchain::engine::apply_signature(store, contract_id, envelope),
        Some(TxPayload::IssueCredential {
            credential,
            issuer_public_key,
        }) => credential_ops::apply_issue(store, credential, issuer_public_key),
        Some(TxPayload::RevokeCredential {
            id,
            revoked_at,
            issuer_public_key,
            signature,
        }) => credential_ops::apply_revoke(
            store,
            &credential_ops::RevokeRequest {
                id,
                revoked_at: *revoked_at,
                issuer_public_key,
                signature,
            },
        ),
        Some(TxPayload::RegisterIssuerCredentialKey { registration }) => {
            issuer_keys::apply_register_credential_key(store, registration)
        }
        Some(TxPayload::PublishIssuerStatusList { status_list }) => {
            status_lists::apply_publish_status_list(store, status_list)
        }
        Some(TxPayload::SignedTransfer { nonce, signature }) => {
            value::apply_signed_transfer(store, tx, *nonce, signature)
        }
        Some(TxPayload::SavingsLock {
            unlock_at,
            nonce,
            signature,
        }) => value::apply_savings_lock(store, tx, *unlock_at, *nonce, signature),
        Some(TxPayload::SavingsRelease {
            owner,
            lock_id,
            nonce,
            signature,
        }) => value::apply_savings_release(store, tx, owner, lock_id, *nonce, signature),
        Some(TxPayload::QuarantineAlgorithm { order }) => crate::crypto::quarantine::apply_order(
            store,
            order,
            crate::crypto::quarantine::MAINNET_AUTHORITY_PUBLIC_KEY,
        ),
        Some(TxPayload::ChangeValidatorSet(signed)) => {
            crate::consensus::set_change::apply_change(store, signed, tx.block_height)
                .map_err(StorageError::TransactionValidationFailed)
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::did::did_from_pubkey_hex;
    use crate::identity::operations::{register_message, revoke_message, rotate_message};
    use crate::identity::recovery_commitment::commit_recovery_message;
    use crate::identity::signing::{MlDsaSigningProvider, SigningProvider};
    use crate::identity::vault_entries::{add_vault_entry_message, revoke_vault_entry_message};
    use crate::storage::traits::{IdentityRecord, VaultEntry, VaultEntryKind};
    use crate::storage::MemoryStore;

    fn sign(provider: &MlDsaSigningProvider, message: &str) -> String {
        hex::encode(provider.sign(message.as_bytes()).unwrap())
    }

    fn identity_of(provider: &MlDsaSigningProvider) -> (String, String) {
        let public_key = hex::encode(provider.public_key());
        (did_from_pubkey_hex(&public_key), public_key)
    }

    fn tx_with(payload: TxPayload) -> Transaction {
        Transaction {
            id: "identity-op".to_string(),
            block_height: 1,
            timestamp: 100,
            input_did: String::new(),
            output_recipient: String::new(),
            amount: 0,
            state: "confirmed".to_string(),
            fee: 0,
            payload: Some(payload),
        }
    }

    fn register_tx(provider: &MlDsaSigningProvider) -> Transaction {
        register_tx_with_recovery(provider, None)
    }

    fn register_tx_with_recovery(
        provider: &MlDsaSigningProvider,
        recovery_commitment: Option<&str>,
    ) -> Transaction {
        let (did, public_key) = identity_of(provider);
        tx_with(TxPayload::RegisterIdentity {
            record: IdentityRecord {
                did: did.clone(),
                public_key,
                created_at: 100,
                updated_at: 100,
                status: "active".to_string(),
                migrated_from: None,
                signature_algorithm: None,
                civil_anchors: Vec::new(),
                recovery_commitment: recovery_commitment.map(str::to_string),
                secondary_key: None,
                vault_entries: Vec::new(),
            },
            secondary_signature: None,
            owner_signature: Some(sign(provider, &register_message(&did, recovery_commitment))),
        })
    }

    fn apply_on_both(nodes: [&MemoryStore; 2], tx: &Transaction) {
        for node in nodes {
            apply_tx_payload(node, tx).unwrap();
        }
    }

    #[test]
    fn revocation_in_a_block_reaches_every_node() {
        let (node_a, node_b) = (MemoryStore::new(), MemoryStore::new());
        let owner = MlDsaSigningProvider::generate();
        let (did, _) = identity_of(&owner);
        apply_on_both([&node_a, &node_b], &register_tx(&owner));

        let revoke = tx_with(TxPayload::RevokeIdentity {
            did: did.clone(),
            revoked_at: 200,
            secondary_signature: None,
            owner_signature: sign(&owner, &revoke_message(&did)),
        });
        apply_on_both([&node_a, &node_b], &revoke);

        let on_a = node_a.read_identity(&did).unwrap();
        let on_b = node_b.read_identity(&did).unwrap();
        assert_eq!(on_b.status, "revoked");
        assert_eq!(on_a, on_b);
    }

    #[test]
    fn rotation_in_a_block_reaches_every_node_and_kills_old_key() {
        let (node_a, node_b) = (MemoryStore::new(), MemoryStore::new());
        let owner = MlDsaSigningProvider::generate();
        let recovery = MlDsaSigningProvider::generate();
        let successor = MlDsaSigningProvider::generate();
        let next = MlDsaSigningProvider::generate();
        let (did, _) = identity_of(&owner);
        let (recovery_did, recovery_public_key) = identity_of(&recovery);
        let (_, new_public_key) = identity_of(&successor);
        let (next_did, _) = identity_of(&next);
        apply_on_both(
            [&node_a, &node_b],
            &register_tx_with_recovery(&owner, Some(&recovery_did)),
        );

        let message = rotate_message(&did, &new_public_key, &next_did);
        let rotate = tx_with(TxPayload::RotateIdentity {
            did: did.clone(),
            new_public_key: new_public_key.clone(),
            recovery_public_key,
            new_recovery_commitment: next_did,
            rotated_at: 300,
            recovery_signature: sign(&recovery, &message),
            new_secondary_key: None,
            current_secondary_signature: None,
            new_secondary_signature: None,
            new_key_signature: sign(&successor, &message),
        });
        apply_on_both([&node_a, &node_b], &rotate);

        let on_b = node_b.read_identity(&did).unwrap();
        assert_eq!(on_b.public_key, new_public_key);
        assert_eq!(node_a.read_identity(&did).unwrap(), on_b);
        let stolen_key_revocation = tx_with(TxPayload::RevokeIdentity {
            did: did.clone(),
            revoked_at: 400,
            secondary_signature: None,
            owner_signature: sign(&owner, &revoke_message(&did)),
        });
        assert!(apply_tx_payload(&node_b, &stolen_key_revocation).is_err());
    }

    #[test]
    fn prevalidation_accepts_a_signed_payload_without_writing_it() {
        let node = MemoryStore::new();
        let owner = MlDsaSigningProvider::generate();
        let (did, _) = identity_of(&owner);

        prevalidate::prevalidate_signed_payload(&node, &register_tx(&owner)).unwrap();

        assert!(node.read_identity(&did).is_err());
    }

    #[test]
    fn prevalidation_rejects_transactions_without_a_signed_payload() {
        for payload in [None, Some(TxPayload::Transfer { amount: 0 })] {
            let unsigned = Transaction {
                payload,
                ..tx_with(TxPayload::Transfer { amount: 0 })
            };
            assert!(
                prevalidate::prevalidate_signed_payload(&MemoryStore::new(), &unsigned).is_err()
            );
        }
    }

    #[test]
    fn prevalidation_rejects_a_payload_the_block_would_reject() {
        let node = MemoryStore::new();
        let owner = MlDsaSigningProvider::generate();
        let thief = MlDsaSigningProvider::generate();
        let (did, _) = identity_of(&owner);
        apply_tx_payload(&node, &register_tx(&owner)).unwrap();

        let forged = tx_with(TxPayload::RevokeIdentity {
            did: did.clone(),
            revoked_at: 200,
            secondary_signature: None,
            owner_signature: sign(&thief, &revoke_message(&did)),
        });

        assert!(prevalidate::prevalidate_signed_payload(&node, &forged).is_err());
    }

    #[test]
    fn forged_revocation_in_a_block_is_rejected_by_receiving_node() {
        let node = MemoryStore::new();
        let owner = MlDsaSigningProvider::generate();
        let thief = MlDsaSigningProvider::generate();
        let (did, _) = identity_of(&owner);
        apply_tx_payload(&node, &register_tx(&owner)).unwrap();

        let forged = tx_with(TxPayload::RevokeIdentity {
            did: did.clone(),
            revoked_at: 200,
            secondary_signature: None,
            owner_signature: sign(&thief, &revoke_message(&did)),
        });
        assert!(apply_tx_payload(&node, &forged).is_err());
        assert_eq!(node.read_identity(&did).unwrap().status, "active");
    }

    #[test]
    fn forged_registration_in_a_block_is_rejected_by_receiving_node() {
        let node = MemoryStore::new();
        let owner = MlDsaSigningProvider::generate();
        let attacker = MlDsaSigningProvider::generate();
        let (did, _) = identity_of(&owner);
        let mut tx = register_tx(&owner);
        if let Some(TxPayload::RegisterIdentity {
            owner_signature, ..
        }) = &mut tx.payload
        {
            *owner_signature = Some(sign(&attacker, &register_message(&did, None)));
        }
        assert!(apply_tx_payload(&node, &tx).is_err());
        assert!(node.read_identity(&did).is_err());
    }

    #[test]
    fn unsigned_registration_in_a_block_is_rejected_by_receiving_node() {
        let node = MemoryStore::new();
        let victim = MlDsaSigningProvider::generate();
        let attacker_recovery = MlDsaSigningProvider::generate();
        let (did, _) = identity_of(&victim);
        let (attacker_recovery_did, _) = identity_of(&attacker_recovery);
        let mut tx = register_tx_with_recovery(&victim, Some(&attacker_recovery_did));
        if let Some(TxPayload::RegisterIdentity {
            owner_signature, ..
        }) = &mut tx.payload
        {
            *owner_signature = None;
        }
        assert!(apply_tx_payload(&node, &tx).is_err());
        assert!(node.read_identity(&did).is_err());
    }

    fn phone_copy() -> VaultEntry {
        VaultEntry {
            entry_id: "0378ffe5".to_string(),
            kind: VaultEntryKind::Device,
            label: "iPhone".to_string(),
            sealed_key: r#"{"kdf":"hkdf","ciphertext":"aa"}"#.to_string(),
            added_at: 150,
            revoked_at: None,
        }
    }

    #[test]
    fn vault_copy_in_a_block_reaches_every_node() {
        let (node_a, node_b) = (MemoryStore::new(), MemoryStore::new());
        let owner = MlDsaSigningProvider::generate();
        let (did, _) = identity_of(&owner);
        apply_on_both([&node_a, &node_b], &register_tx(&owner));

        let add = tx_with(TxPayload::AddVaultEntry {
            did: did.clone(),
            entry: phone_copy(),
            secondary_signature: None,
            owner_signature: sign(&owner, &add_vault_entry_message(&did, &phone_copy())),
        });
        apply_on_both([&node_a, &node_b], &add);
        let revoke = tx_with(TxPayload::RevokeVaultEntry {
            did: did.clone(),
            entry_id: phone_copy().entry_id,
            revoked_at: 250,
            secondary_signature: None,
            owner_signature: sign(&owner, &revoke_vault_entry_message(&did, "0378ffe5")),
        });
        apply_on_both([&node_a, &node_b], &revoke);

        let on_b = node_b.read_identity(&did).unwrap();
        assert_eq!(on_b.vault_entries[0].revoked_at, Some(250));
        assert_eq!(node_a.read_identity(&did).unwrap(), on_b);
    }

    #[test]
    fn forged_vault_copy_in_a_block_is_rejected_by_receiving_node() {
        let node = MemoryStore::new();
        let owner = MlDsaSigningProvider::generate();
        let thief = MlDsaSigningProvider::generate();
        let (did, _) = identity_of(&owner);
        apply_tx_payload(&node, &register_tx(&owner)).unwrap();

        let forged = tx_with(TxPayload::AddVaultEntry {
            did: did.clone(),
            entry: phone_copy(),
            secondary_signature: None,
            owner_signature: sign(&thief, &add_vault_entry_message(&did, &phone_copy())),
        });
        assert!(apply_tx_payload(&node, &forged).is_err());
        assert!(node.read_identity(&did).unwrap().vault_entries.is_empty());
    }

    #[test]
    fn rotation_keeps_the_vault_copies() {
        let node = MemoryStore::new();
        let owner = MlDsaSigningProvider::generate();
        let recovery = MlDsaSigningProvider::generate();
        let successor = MlDsaSigningProvider::generate();
        let next = MlDsaSigningProvider::generate();
        let (did, _) = identity_of(&owner);
        let (recovery_did, recovery_public_key) = identity_of(&recovery);
        let (_, new_public_key) = identity_of(&successor);
        let (next_did, _) = identity_of(&next);
        apply_tx_payload(
            &node,
            &register_tx_with_recovery(&owner, Some(&recovery_did)),
        )
        .unwrap();
        apply_tx_payload(
            &node,
            &tx_with(TxPayload::AddVaultEntry {
                did: did.clone(),
                entry: phone_copy(),
                secondary_signature: None,
                owner_signature: sign(&owner, &add_vault_entry_message(&did, &phone_copy())),
            }),
        )
        .unwrap();

        let message = rotate_message(&did, &new_public_key, &next_did);
        apply_tx_payload(
            &node,
            &tx_with(TxPayload::RotateIdentity {
                did: did.clone(),
                new_public_key,
                recovery_public_key,
                new_recovery_commitment: next_did,
                rotated_at: 300,
                recovery_signature: sign(&recovery, &message),
                new_secondary_key: None,
                current_secondary_signature: None,
                new_secondary_signature: None,
                new_key_signature: sign(&successor, &message),
            }),
        )
        .unwrap();

        assert_eq!(
            node.read_identity(&did).unwrap().vault_entries,
            vec![phone_copy()]
        );
    }
    #[test]
    fn legacy_identity_gains_a_recovery_key_that_rotates_on_every_node() {
        let (node_a, node_b) = (MemoryStore::new(), MemoryStore::new());
        let owner = MlDsaSigningProvider::generate();
        let recovery = MlDsaSigningProvider::generate();
        let successor = MlDsaSigningProvider::generate();
        let next = MlDsaSigningProvider::generate();
        let (did, _) = identity_of(&owner);
        let (recovery_did, recovery_public_key) = identity_of(&recovery);
        let (_, new_public_key) = identity_of(&successor);
        let (next_did, _) = identity_of(&next);
        apply_on_both([&node_a, &node_b], &register_tx(&owner));

        let commit = tx_with(TxPayload::CommitRecoveryKey {
            did: did.clone(),
            recovery_commitment: recovery_did.clone(),
            committed_at: 200,
            secondary_signature: None,
            owner_signature: sign(&owner, &commit_recovery_message(&did, &recovery_did)),
        });
        apply_on_both([&node_a, &node_b], &commit);

        let message = rotate_message(&did, &new_public_key, &next_did);
        let rotate = tx_with(TxPayload::RotateIdentity {
            did: did.clone(),
            new_public_key: new_public_key.clone(),
            recovery_public_key,
            new_recovery_commitment: next_did.clone(),
            rotated_at: 300,
            recovery_signature: sign(&recovery, &message),
            new_secondary_key: None,
            current_secondary_signature: None,
            new_secondary_signature: None,
            new_key_signature: sign(&successor, &message),
        });
        apply_on_both([&node_a, &node_b], &rotate);

        let on_a = node_a.read_identity(&did).unwrap();
        let on_b = node_b.read_identity(&did).unwrap();
        assert_eq!(on_b.public_key, new_public_key);
        assert_eq!(on_b.recovery_commitment, Some(next_did));
        assert_eq!(on_a, on_b);
    }

    #[test]
    fn forged_recovery_commitment_in_a_block_is_rejected_by_receiving_node() {
        let node = MemoryStore::new();
        let owner = MlDsaSigningProvider::generate();
        let thief = MlDsaSigningProvider::generate();
        let (did, _) = identity_of(&owner);
        let (thief_did, _) = identity_of(&thief);
        apply_tx_payload(&node, &register_tx(&owner)).unwrap();
        let forged = tx_with(TxPayload::CommitRecoveryKey {
            did: did.clone(),
            recovery_commitment: thief_did.clone(),
            committed_at: 200,
            secondary_signature: None,
            owner_signature: sign(&thief, &commit_recovery_message(&did, &thief_did)),
        });
        assert!(apply_tx_payload(&node, &forged).is_err());
        assert_eq!(node.read_identity(&did).unwrap().recovery_commitment, None);
    }

    #[test]
    fn a_node_replaying_the_chain_across_a_quarantine_order_reaches_the_same_state() {
        use crate::crypto::quarantine::{
            apply_order, chain_id, order_message, QuarantineAction, QuarantineOrder,
        };
        let earlier = MlDsaSigningProvider::generate();
        let later = MlDsaSigningProvider::generate();
        let authority = pqc_crypto_module::slhdsa::generate_keypair_128f_raw();
        let authority_key = hex::encode(authority.public_key.as_bytes());
        let genesis = crate::channel::genesis::create_genesis_block(
            "default",
            &crate::channel::config::ChannelConfig::default(),
        );
        let fresh_node = || {
            let node = MemoryStore::new();
            node.write_block(&genesis).unwrap();
            node
        };
        let mut order = QuarantineOrder {
            action: QuarantineAction::Quarantine,
            algorithm: crate::identity::signing::SigningAlgorithm::MlDsa65,
            sequence: 1,
            issued_at: 200,
            reason: "lattice attack published".to_string(),
            authority_signature: String::new(),
        };
        let message = order_message(&chain_id(&fresh_node()).unwrap(), &order);
        order.authority_signature = hex::encode(
            pqc_crypto_module::slhdsa::sign_message_128f_raw(
                &authority.private_key,
                message.as_bytes(),
            )
            .unwrap()
            .as_bytes(),
        );
        let replay = || {
            let node = fresh_node();
            apply_tx_payload(&node, &register_tx(&earlier)).unwrap();
            apply_order(&node, &order, &authority_key).unwrap();
            assert!(apply_tx_payload(&node, &register_tx(&later)).is_err());
            node
        };

        let live = replay();
        let resynced = replay();
        let dids = |node: &MemoryStore| {
            let mut dids: Vec<String> = node
                .list_identities()
                .unwrap()
                .into_iter()
                .map(|identity| identity.did)
                .collect();
            dids.sort();
            dids
        };
        assert_eq!(dids(&live), vec![identity_of(&earlier).0]);
        assert_eq!(dids(&live), dids(&resynced));
        assert_eq!(
            live.read_algorithm_quarantine().unwrap(),
            resynced.read_algorithm_quarantine().unwrap()
        );
    }
}
