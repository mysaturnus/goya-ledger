use crate::storage::traits::{Block, BlockStore};

pub struct ChainStateRule {
    pub column_family: &'static str,
    pub key_prefix: &'static [u8],
}

pub const CHAIN_STATE: [ChainStateRule; 14] = [
    ChainStateRule {
        column_family: "transactions",
        key_prefix: b"",
    },
    ChainStateRule {
        column_family: "tx_by_block",
        key_prefix: b"",
    },
    ChainStateRule {
        column_family: "identities",
        key_prefix: b"",
    },
    ChainStateRule {
        column_family: "credentials",
        key_prefix: b"",
    },
    ChainStateRule {
        column_family: "cred_by_subject",
        key_prefix: b"",
    },
    ChainStateRule {
        column_family: "issuer_credential_keys",
        key_prefix: b"",
    },
    ChainStateRule {
        column_family: "issuer_status_lists",
        key_prefix: b"",
    },
    ChainStateRule {
        column_family: "notarizations",
        key_prefix: b"",
    },
    ChainStateRule {
        column_family: "ownership_transfers",
        key_prefix: b"",
    },
    ChainStateRule {
        column_family: "lexcontracts",
        key_prefix: b"",
    },
    ChainStateRule {
        column_family: "civil_anchors",
        key_prefix: b"",
    },
    ChainStateRule {
        column_family: "state_versions",
        key_prefix: b"retired-key/",
    },
    ChainStateRule {
        column_family: "meta",
        key_prefix: b"algorithm_quarantine",
    },
    ChainStateRule {
        column_family: "meta",
        key_prefix: b"valset/",
    },
];

pub struct ChainStateEntry {
    pub column_family: &'static str,
    pub key: Vec<u8>,
    pub value: Vec<u8>,
}

pub fn digest_chain_state(entries: &[ChainStateEntry]) -> String {
    let mut encoded = Vec::new();
    for entry in entries {
        for part in [entry.column_family.as_bytes(), &entry.key, &entry.value] {
            encoded.extend_from_slice(&(part.len() as u64).to_le_bytes());
            encoded.extend_from_slice(part);
        }
    }
    hex::encode(crate::crypto::hasher::hash_with(
        crate::crypto::hasher::HashAlgorithm::Sha3_256,
        &encoded,
    ))
}

#[derive(Clone, Copy)]
pub struct StateCheckpoint<'a> {
    pub genesis_hash: &'a str,
    pub height: u64,
    pub block_hash: &'a str,
    pub state_digest: &'a str,
}

pub const MAINNET_STATE_CHECKPOINTS: [StateCheckpoint<'static>; 1] = [StateCheckpoint {
    genesis_hash: "0e1eec13edd44cb64447c1466e19612c17e91c1e6d5990f253dce26806942e6d",
    height: 182,
    block_hash: "d7289bfca0fb01443f87d219aa975e0dfc06b7bd205cdbf9c588b8660f2c922a",
    state_digest: "bf97609da0944f0b5f388e327a6596b85dd0312af82219defa2ea55f4cf5ca03",
}];

pub fn verify_state_checkpoint(
    store: &dyn BlockStore,
    block: &Block,
    checkpoints: &[StateCheckpoint],
) -> Result<(), String> {
    let Some(checkpoint) = checkpoints.iter().find(|c| c.height == block.height) else {
        return Ok(());
    };
    let genesis_hash = store
        .read_block(0)
        .map(|genesis| hex::encode(crate::mining::block_hash(&genesis)))
        .map_err(|e| format!("state checkpoint {}: reading genesis: {e}", block.height))?;
    if genesis_hash != checkpoint.genesis_hash {
        return Ok(());
    }
    let block_hash = hex::encode(crate::mining::block_hash(block));
    if block_hash != checkpoint.block_hash {
        return Err(format!(
            "block {} is {block_hash}, the state checkpoint seals {}",
            block.height, checkpoint.block_hash
        ));
    }
    let state_digest = store
        .chain_state_digest()
        .map_err(|e| format!("state checkpoint {}: {e}", block.height))?;
    if state_digest != checkpoint.state_digest {
        return Err(format!(
            "state after block {} digests to {state_digest}, the checkpoint seals {}",
            block.height, checkpoint.state_digest
        ));
    }
    Ok(())
}

#[cfg(all(test, feature = "rocksdb-storage"))]
mod tests {
    use super::*;
    use crate::identity::signing::SigningAlgorithm;
    use crate::storage::traits::{IdentityRecord, StateVersion, Transaction};
    use crate::storage::RocksDbBlockStore;

    fn block(height: u64, transaction_data: Vec<Transaction>) -> Block {
        Block {
            height,
            timestamp: 1_000 + height,
            parent_hash: [0; 32],
            merkle_root: [0; 32],
            transactions: transaction_data.iter().map(|tx| tx.id.clone()).collect(),
            proposer: "validator".to_string(),
            signature: vec![1],
            signature_algorithm: SigningAlgorithm::MlDsa65,
            endorsements: vec![],
            secondary_signature: None,
            secondary_signature_algorithm: None,
            hash_algorithm: Default::default(),
            orderer_signature: None,
            commit_qc: None,
            transaction_data,
        }
    }

    fn reward(id: &str) -> Transaction {
        Transaction {
            id: id.to_string(),
            block_height: 0,
            timestamp: 1,
            input_did: "coinbase".to_string(),
            output_recipient: "did:goya:validator".to_string(),
            amount: 50,
            state: "pending".to_string(),
            fee: 0,
            payload: None,
        }
    }

    fn orphan_identity() -> IdentityRecord {
        IdentityRecord {
            did: "did:goya:orphan".to_string(),
            public_key: "ab".repeat(32),
            created_at: 1,
            updated_at: 1,
            status: "active".to_string(),
            migrated_from: None,
            signature_algorithm: None,
            civil_anchors: Vec::new(),
            recovery_commitment: None,
            vault_entries: Vec::new(),
            secondary_key: None,
        }
    }

    fn chain(dir: &std::path::Path) -> (RocksDbBlockStore, Vec<Block>) {
        let store = RocksDbBlockStore::new(dir).unwrap();
        let blocks = vec![
            block(0, vec![]),
            block(1, vec![reward("r1")]),
            block(2, vec![reward("r2")]),
        ];
        store.write_block(&blocks[0]).unwrap();
        for block in &blocks[1..] {
            crate::mining::persist_block(&store, block).unwrap();
        }
        (store, blocks)
    }

    fn hash_of(block: &Block) -> String {
        hex::encode(crate::mining::block_hash(block))
    }

    #[test]
    fn digest_covers_chain_state_and_ignores_node_local_data() {
        let dir = tempfile::tempdir().unwrap();
        let (store, _) = chain(dir.path());
        let sealed = store.chain_state_digest().unwrap();
        store
            .write_vault("did:goya:local", &serde_json::json!({"sealed": "x"}))
            .unwrap();
        store
            .write_state_version(
                "vault/did:goya:local",
                &StateVersion {
                    version: 1,
                    head_hash: "h".to_string(),
                },
            )
            .unwrap();
        store
            .write_genesis_epoch(&crate::consensus::epochs::Epoch {
                activation_height: 0,
                validator_ids: vec!["v0".to_string()],
                vote_keys: [("v0".to_string(), "aa".to_string())].into(),
                attester_keys: [("v0".to_string(), "bb".to_string())].into(),
                block_signers: ["aa".to_string()].into(),
            })
            .unwrap();
        assert_eq!(store.chain_state_digest().unwrap(), sealed);
        store.write_identity(&orphan_identity()).unwrap();
        assert_ne!(store.chain_state_digest().unwrap(), sealed);
    }

    #[test]
    fn checkpoint_accepts_the_sealed_state_and_refuses_any_other() {
        let dir = tempfile::tempdir().unwrap();
        let (store, blocks) = chain(dir.path());
        let (genesis_hash, block_hash) = (hash_of(&blocks[0]), hash_of(&blocks[2]));
        let state_digest = store.chain_state_digest().unwrap();
        let sealed = StateCheckpoint {
            genesis_hash: &genesis_hash,
            height: 2,
            block_hash: &block_hash,
            state_digest: &state_digest,
        };
        assert_eq!(
            verify_state_checkpoint(&store, &blocks[2], &[sealed]),
            Ok(())
        );
        store.write_identity(&orphan_identity()).unwrap();
        let refusal = verify_state_checkpoint(&store, &blocks[2], &[sealed]).unwrap_err();
        assert!(refusal.contains("digests to"), "{refusal}");
        let other_chain = StateCheckpoint {
            genesis_hash: "ff",
            ..sealed
        };
        assert_eq!(
            verify_state_checkpoint(&store, &blocks[2], &[other_chain]),
            Ok(())
        );
    }

    #[test]
    fn persist_block_enforces_the_mainnet_checkpoint() {
        let dir = tempfile::tempdir().unwrap();
        let store = RocksDbBlockStore::new(dir.path()).unwrap();
        let genesis = Block {
            timestamp: crate::channel::genesis::network_genesis_timestamp("mainnet"),
            ..crate::channel::genesis::create_genesis_block(
                "default",
                &crate::channel::config::ChannelConfig::default(),
            )
        };
        store.write_block(&genesis).unwrap();
        let refusal = crate::mining::persist_block(&store, &block(182, vec![])).unwrap_err();
        assert!(
            refusal.contains("the state checkpoint seals d7289bfc"),
            "{refusal}"
        );
    }

    #[test]
    fn clearing_and_replaying_drops_state_no_block_produced() {
        let dir = tempfile::tempdir().unwrap();
        let (store, blocks) = chain(dir.path());
        let replayed_from_genesis = store.chain_state_digest().unwrap();
        store.write_identity(&orphan_identity()).unwrap();
        store
            .write_transaction(&reward("never-in-a-block"))
            .unwrap();
        store.clear_chain_state().unwrap();
        for block in &blocks[1..] {
            crate::mining::persist_block(&store, block).unwrap();
        }
        assert_eq!(store.chain_state_digest().unwrap(), replayed_from_genesis);
        assert!(store.read_identity("did:goya:orphan").is_err());
    }
}
