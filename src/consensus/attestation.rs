use std::collections::{BTreeSet, HashMap};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};

use crate::consensus::epochs::EpochSchedule;
use crate::identity::signing::{SigningProvider, SlhDsaSigningProvider};
use crate::mining::block_hash_with;
use crate::storage::errors::StorageError;
use crate::storage::traits::{Block, BlockAttestation};
use crate::storage::BlockStore;

const PUBLIC_KEY_BYTES: usize = pqc_crypto_module::slhdsa::PK_BYTES;
const MAX_AWAITING_PER_ATTESTER: usize = 256;

pub struct BlockAttestor {
    pub validator_id: String,
    pub signer: SlhDsaSigningProvider,
    pub schedule: Arc<EpochSchedule>,
    pub store: Arc<dyn BlockStore>,
    pub awaiting_blocks: Mutex<BTreeSet<BlockAttestation>>,
    pub sealing: Mutex<()>,
}

impl BlockAttestor {
    pub fn is_attester_at(&self, height: u64) -> bool {
        let own_key = hex::encode(self.signer.public_key());
        self.schedule
            .anchors_at(height)
            .attester_keys
            .get(&self.validator_id)
            .is_some_and(|key| key.eq_ignore_ascii_case(&own_key))
    }

    pub fn attest(&self, block: &Block) -> Result<BlockAttestation, String> {
        if !self.is_attester_at(block.height) {
            return Err(format!(
                "{} does not seal block {}: not an attester of the epoch in force there",
                self.validator_id, block.height
            ));
        }
        let _sealing = self.sealing.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(own) = self.own_attestation(block.height)? {
            return Ok(own);
        }
        let signature = self
            .signer
            .sign(&block_hash_with(block.hash_algorithm, block))
            .map_err(|e| format!("SLH-DSA attestation of block {} failed: {e}", block.height))?;
        let attestation = BlockAttestation {
            height: block.height,
            validator_id: self.validator_id.clone(),
            signature,
        };
        self.store
            .write_block_attestation(&attestation)
            .map_err(|e| format!("storing own attestation of block {}: {e}", block.height))?;
        self.accept_awaiting_blocks();
        Ok(attestation)
    }

    pub fn seal_missing(
        &self,
        received: &[BlockAttestation],
        certify: impl Fn(&Block) -> Result<(), String>,
    ) -> Vec<BlockAttestation> {
        for attestation in received {
            if let Err(reason) = self.accept(attestation) {
                log::warn!("BFT: attestation dropped: {reason}");
            }
        }
        self.sealed_heights()
            .filter_map(|height| {
                self.attest_unsealed(height, &certify)
                    .unwrap_or_else(|reason| {
                        log::error!("BFT: {reason}");
                        None
                    })
            })
            .collect()
    }

    pub fn own_seals_to_resend(&self) -> Vec<BlockAttestation> {
        self.sealed_heights()
            .filter_map(|height| match self.store.block_attestations(height) {
                Ok(attestations) if attestations.len() < self.attesters_at(height) => attestations
                    .into_iter()
                    .find(|a| a.validator_id == self.validator_id),
                Ok(_) => None,
                Err(e) => {
                    log::error!("BFT: reading attestations of block {height}: {e}");
                    None
                }
            })
            .collect()
    }

    fn sealed_heights(&self) -> impl Iterator<Item = u64> {
        let latest = self
            .store
            .get_latest_height()
            .map_err(|e| log::warn!("BFT: sealing sweep skipped, latest height unreadable: {e}"))
            .ok();
        let first_sealed = latest.and_then(|latest| {
            (0..=latest).find(|&height| {
                self.store
                    .block_attestations(height)
                    .is_ok_and(|attestations| !attestations.is_empty())
            })
        });
        first_sealed
            .zip(latest)
            .into_iter()
            .flat_map(|(first, latest)| first..=latest)
    }

    fn attest_unsealed(
        &self,
        height: u64,
        certify: &impl Fn(&Block) -> Result<(), String>,
    ) -> Result<Option<BlockAttestation>, String> {
        if !self.is_attester_at(height) || self.own_attestation(height)?.is_some() {
            return Ok(None);
        }
        let block = match self.store.read_block(height) {
            Ok(block) => block,
            Err(StorageError::KeyNotFound(_)) => return Ok(None),
            Err(e) => {
                return Err(format!(
                    "sealing sweep: reading block {height} failed ({e})"
                ))
            }
        };
        certify(&block).map_err(|reason| format!("block {height} left unsealed: {reason}"))?;
        self.attest(&block).map(Some)
    }

    fn own_attestation(&self, height: u64) -> Result<Option<BlockAttestation>, String> {
        self.store
            .block_attestations(height)
            .map(|attestations| {
                attestations
                    .into_iter()
                    .find(|a| a.validator_id == self.validator_id)
            })
            .map_err(|e| format!("reading attestations of block {height}: {e}"))
    }

    pub fn other_attesters(&self) -> usize {
        let next_height = self.store.get_latest_height().map_or(0, |tip| tip + 1);
        self.attesters_at(next_height).saturating_sub(1)
    }

    fn attesters_at(&self, height: u64) -> usize {
        self.schedule.anchors_at(height).attester_keys.len()
    }

    pub fn accept(&self, attestation: &BlockAttestation) -> Result<(), String> {
        let attester_keys = self.schedule.anchors_at(attestation.height).attester_keys;
        let public_key = attester_keys
            .get(&attestation.validator_id)
            .ok_or_else(|| format!("{} is not a registered attester", attestation.validator_id))?;
        let block = match self.store.read_block(attestation.height) {
            Ok(block) => block,
            Err(StorageError::KeyNotFound(_)) => {
                self.await_block(attestation.clone());
                return Ok(());
            }
            Err(e) => {
                return Err(format!(
                    "attestation from {} for block {}: reading block failed ({e})",
                    attestation.validator_id, attestation.height
                ))
            }
        };
        if !crate::signature::verify::verify_slhdsa128s(
            public_key,
            &block_hash_with(block.hash_algorithm, &block),
            &hex::encode(&attestation.signature),
        ) {
            return Err(format!(
                "attestation from {} for block {}: SLH-DSA signature does not verify",
                attestation.validator_id, attestation.height
            ));
        }
        self.store
            .write_block_attestation(attestation)
            .map_err(|e| format!("storing attestation of block {}: {e}", attestation.height))
    }

    fn await_block(&self, attestation: BlockAttestation) {
        let mut awaiting = self
            .awaiting_blocks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let attester = attestation.validator_id.clone();
        awaiting.insert(attestation);
        let is_over_quota = awaiting
            .iter()
            .filter(|a| a.validator_id == attester)
            .count()
            > MAX_AWAITING_PER_ATTESTER;
        if let Some(highest) = awaiting
            .iter()
            .rev()
            .find(|a| is_over_quota && a.validator_id == attester)
            .cloned()
        {
            awaiting.remove(&highest);
        }
    }

    pub fn accept_awaiting_blocks(&self) {
        let awaiting = std::mem::take(
            &mut *self
                .awaiting_blocks
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
        );
        for attestation in awaiting {
            if let Err(reason) = self.accept(&attestation) {
                log::warn!("BFT: attestation dropped: {reason}");
            }
        }
    }
}

pub fn attester_keys_from_env_str(entries: &str) -> Result<HashMap<String, String>, String> {
    let mut keys = HashMap::new();
    for entry in entries.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        let (id, public_key_hex) = entry
            .split_once(':')
            .ok_or_else(|| format!("expected 'id:hex_pk', got '{entry}'"))?;
        let is_public_key =
            hex::decode(public_key_hex.trim()).is_ok_and(|bytes| bytes.len() == PUBLIC_KEY_BYTES);
        if !is_public_key {
            return Err(format!(
                "attester {id}: expected {PUBLIC_KEY_BYTES}-byte SLH-DSA public key in hex"
            ));
        }
        if keys
            .insert(id.trim().to_string(), public_key_hex.trim().to_lowercase())
            .is_some()
        {
            return Err(format!("duplicate attester {id}"));
        }
    }
    Ok(keys)
}

pub fn load_or_create_attestation_key(path: &Path) -> Result<SlhDsaSigningProvider, String> {
    if path.exists() {
        let data = std::fs::read(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
        if data.len() <= PUBLIC_KEY_BYTES {
            return Err(format!(
                "{} holds {} bytes, too short for an SLH-DSA key",
                path.display(),
                data.len()
            ));
        }
        let (public_key, secret_key) = data.split_at(PUBLIC_KEY_BYTES);
        return SlhDsaSigningProvider::from_bytes(secret_key, public_key)
            .map_err(|e| format!("loading {}: {e}", path.display()));
    }
    let signer = SlhDsaSigningProvider::generate();
    let mut contents = signer.public_key_bytes().to_vec();
    contents.extend_from_slice(signer.private_key_bytes());
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut file| file.write_all(&contents))
        .map_err(|e| format!("writing {}: {e}", path.display()))?;
    zeroize::Zeroize::zeroize(&mut contents);
    Ok(signer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::MemoryStore;

    fn store_with_blocks(heights: &[u64]) -> Arc<MemoryStore> {
        let store = Arc::new(MemoryStore::new());
        for &height in heights {
            store
                .write_block(&Block {
                    height,
                    timestamp: 1000 + height,
                    parent_hash: [0u8; 32],
                    merkle_root: [height as u8; 32],
                    transactions: vec![],
                    proposer: "proposer".into(),
                    signature: vec![],
                    signature_algorithm: Default::default(),
                    endorsements: vec![],
                    secondary_signature: None,
                    secondary_signature_algorithm: None,
                    hash_algorithm: Default::default(),
                    orderer_signature: None,
                    commit_qc: None,
                    transaction_data: vec![],
                })
                .unwrap();
        }
        store
    }

    fn attesting(attester_keys: HashMap<String, String>) -> Arc<EpochSchedule> {
        Arc::new(
            EpochSchedule::pinned_in(
                Arc::new(MemoryStore::new()),
                crate::consensus::epochs::Epoch {
                    activation_height: 0,
                    validator_ids: Vec::new(),
                    vote_keys: Default::default(),
                    attester_keys: attester_keys.into_iter().collect(),
                    block_signers: Default::default(),
                },
            )
            .unwrap(),
        )
    }

    fn sealers(attestors: &[&BlockAttestor]) -> Arc<EpochSchedule> {
        attesting(
            attestors
                .iter()
                .map(|a| (a.validator_id.clone(), hex::encode(a.signer.public_key())))
                .collect(),
        )
    }

    fn attestor(id: &str, store: Arc<MemoryStore>) -> BlockAttestor {
        let signer = SlhDsaSigningProvider::generate();
        BlockAttestor {
            validator_id: id.to_string(),
            schedule: attesting(HashMap::from([(
                id.to_string(),
                hex::encode(signer.public_key()),
            )])),
            signer,
            store,
            awaiting_blocks: Default::default(),
            sealing: Default::default(),
        }
    }

    #[test]
    fn peer_attestation_is_kept_only_when_registered_and_valid() {
        let peer = attestor("v1", store_with_blocks(&[7]));
        let local_store = store_with_blocks(&[7, 8]);
        let mut local = attestor("v0", local_store.clone());
        local.schedule = sealers(&[&local, &peer]);
        let attestation = peer.attest(&peer.store.read_block(7).unwrap()).unwrap();

        let mut tampered = attestation.clone();
        tampered.signature[0] ^= 1;
        let mut unregistered = attestation.clone();
        unregistered.validator_id = "v9".into();
        let mut other_block = attestation.clone();
        other_block.height = 8;

        for rejected in [&tampered, &unregistered, &other_block] {
            assert!(local.accept(rejected).is_err());
        }
        assert!(local_store.block_attestations(7).unwrap().is_empty());
        assert!(local_store.block_attestations(8).unwrap().is_empty());
        local.accept(&attestation).unwrap();
        assert_eq!(
            local_store.block_attestations(7).unwrap(),
            vec![attestation]
        );
    }

    #[test]
    fn attestation_ahead_of_its_block_is_kept_until_the_block_commits() {
        let peer = attestor("v1", store_with_blocks(&[9]));
        let local_store = store_with_blocks(&[]);
        let mut local = attestor("v0", local_store.clone());
        local.schedule = sealers(&[&local, &peer]);
        let block = peer.store.read_block(9).unwrap();
        let early = peer.attest(&block).unwrap();

        let mut forged = early.clone();
        forged.signature[0] ^= 1;
        local.accept(&forged).unwrap();
        local.accept(&early).unwrap();
        assert!(local_store.block_attestations(9).unwrap().is_empty());
        local_store.write_block(&block).unwrap();
        let own = local.attest(&block).unwrap();

        let stored: Vec<String> = local_store
            .block_attestations(9)
            .unwrap()
            .into_iter()
            .map(|a| a.validator_id)
            .collect();
        assert_eq!(stored, vec!["v0".to_string(), "v1".to_string()]);
        assert_eq!(own.validator_id, "v0");
    }

    #[test]
    fn attester_over_its_quota_leaves_the_others_waiting() {
        let flooder = attestor("v1", store_with_blocks(&[9]));
        let honest = attestor("v2", store_with_blocks(&[9]));
        let local_store = store_with_blocks(&[]);
        let mut local = attestor("v0", local_store.clone());
        local.schedule = sealers(&[&local, &flooder, &honest]);
        let block = honest.store.read_block(9).unwrap();
        let kept = honest.attest(&block).unwrap();
        local.accept(&kept).unwrap();

        let flood = BlockAttestation {
            height: 0,
            validator_id: "v1".into(),
            signature: vec![0; 8],
        };
        let quota = MAX_AWAITING_PER_ATTESTER as u64;
        for height in 100..100 + quota + 5 {
            local
                .accept(&BlockAttestation {
                    height,
                    ..flood.clone()
                })
                .unwrap();
        }

        let awaiting = local.awaiting_blocks.lock().unwrap().clone();
        let flooded: Vec<u64> = awaiting
            .iter()
            .filter(|a| a.validator_id == "v1")
            .map(|a| a.height)
            .collect();
        assert_eq!(flooded, (100..100 + quota).collect::<Vec<_>>());
        assert!(awaiting.contains(&kept));
        local_store.write_block(&block).unwrap();
        local.attest(&block).unwrap();
        assert!(local_store.block_attestations(9).unwrap().contains(&kept));
    }

    fn heights(attestations: &[BlockAttestation]) -> Vec<u64> {
        attestations.iter().map(|a| a.height).collect()
    }

    fn certify_all_but(refused: u64) -> impl Fn(&Block) -> Result<(), String> {
        move |block| {
            if block.height == refused {
                Err("commit QC does not verify".into())
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn sweep_seals_only_certified_heights_missing_its_own_seal() {
        let store = store_with_blocks(&[1, 2, 3, 4, 5, 6]);
        let local = attestor("v0", store.clone());
        store
            .write_block_attestation(&BlockAttestation {
                height: 2,
                validator_id: "v1".into(),
                signature: vec![1],
            })
            .unwrap();
        for height in [3, 5] {
            local.attest(&store.read_block(height).unwrap()).unwrap();
        }

        let sealed = local.seal_missing(&[], certify_all_but(6));

        assert_eq!(heights(&sealed), vec![2, 4]);
        assert!(store.block_attestations(1).unwrap().is_empty());
        assert!(store.block_attestations(6).unwrap().is_empty());
        let block = store.read_block(4).unwrap();
        assert!(local
            .signer
            .verify(
                &block_hash_with(block.hash_algorithm, &block),
                &sealed[1].signature
            )
            .unwrap());
        assert!(local.seal_missing(&[], certify_all_but(6)).is_empty());
    }

    #[test]
    fn a_validator_seals_only_heights_of_epochs_it_belongs_to() {
        let store = store_with_blocks(&[3, 4, 5, 6]);
        let mut leaving = attestor("v0", store.clone());
        let epochs: Arc<dyn BlockStore> = Arc::new(MemoryStore::new());
        let own_key = hex::encode(leaving.signer.public_key());
        let genesis = crate::consensus::epochs::Epoch {
            activation_height: 0,
            validator_ids: vec!["v0".into()],
            vote_keys: Default::default(),
            attester_keys: [("v0".to_string(), own_key)].into(),
            block_signers: Default::default(),
        };
        leaving.schedule =
            Arc::new(EpochSchedule::pinned_in(epochs.clone(), genesis.clone()).unwrap());
        epochs
            .write_validator_epoch(
                1,
                &crate::consensus::epochs::Epoch {
                    activation_height: 5,
                    validator_ids: vec!["v1".into()],
                    attester_keys: [("v1".to_string(), "ab".repeat(PUBLIC_KEY_BYTES))].into(),
                    ..genesis
                },
            )
            .unwrap();
        leaving.attest(&store.read_block(3).unwrap()).unwrap();

        let sealed = leaving.seal_missing(&[], certify_all_but(0));

        assert_eq!(heights(&sealed), vec![4]);
        assert!(leaving.attest(&store.read_block(5).unwrap()).is_err());
        assert!(store.block_attestations(5).unwrap().is_empty());
        assert!(store.block_attestations(6).unwrap().is_empty());

        let mut impostor = attestor("v1", store.clone());
        impostor.schedule = leaving.schedule.clone();
        assert!(!impostor.is_attester_at(4));
        assert!(!impostor.is_attester_at(5));
    }

    #[test]
    fn only_own_seals_of_heights_missing_an_attester_are_resent() {
        let store = store_with_blocks(&[1, 2, 3]);
        let mut local = attestor("v0", store.clone());
        local.schedule = attesting(HashMap::from([
            ("v0".to_string(), hex::encode(local.signer.public_key())),
            ("v1".to_string(), "ab".repeat(PUBLIC_KEY_BYTES)),
        ]));
        let complete = local.attest(&store.read_block(1).unwrap()).unwrap();
        store
            .write_block_attestation(&BlockAttestation {
                validator_id: "v1".into(),
                ..complete
            })
            .unwrap();
        let incomplete = local.attest(&store.read_block(2).unwrap()).unwrap();

        assert_eq!(local.own_seals_to_resend(), vec![incomplete]);
    }

    #[test]
    fn sweep_keeps_received_own_seals_instead_of_signing_again() {
        let original = attestor("v0", store_with_blocks(&[1, 2]));
        let own_seals: Vec<BlockAttestation> = [1, 2]
            .iter()
            .map(|&h| {
                original
                    .attest(&original.store.read_block(h).unwrap())
                    .unwrap()
            })
            .collect();
        let resynced_store = store_with_blocks(&[1, 2]);
        let mut resynced = attestor("v0", resynced_store.clone());
        resynced.signer = SlhDsaSigningProvider::from_bytes(
            original.signer.private_key_bytes(),
            original.signer.public_key_bytes(),
        )
        .unwrap();
        resynced.schedule = attesting(HashMap::from([(
            "v0".to_string(),
            hex::encode(original.signer.public_key()),
        )]));

        let sealed = resynced.seal_missing(&own_seals, certify_all_but(0));

        assert!(sealed.is_empty());
        assert_eq!(
            resynced_store.block_attestations(1).unwrap(),
            vec![own_seals[0].clone()]
        );
        assert_eq!(
            resynced_store.block_attestations(2).unwrap(),
            vec![own_seals[1].clone()]
        );
    }

    #[cfg(feature = "rocksdb-storage")]
    #[test]
    fn sealing_leaves_the_chain_state_digest_unchanged() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = Arc::new(crate::storage::adapters::RocksDbBlockStore::new(dir.path()).unwrap());
        let source = store_with_blocks(&[1, 2]);
        for height in [1, 2] {
            store
                .write_block(&source.read_block(height).unwrap())
                .unwrap();
        }
        let local = attestor("v0", source);
        let local = BlockAttestor {
            store: store.clone(),
            ..local
        };
        local.attest(&store.read_block(1).unwrap()).unwrap();
        let before = store.chain_state_digest().unwrap();

        let sealed = local.seal_missing(&[], certify_all_but(0));

        assert_eq!(heights(&sealed), vec![2]);
        assert_eq!(store.chain_state_digest().unwrap(), before);
    }

    #[test]
    fn attester_keys_reject_malformed_entries() {
        let key = "ab".repeat(PUBLIC_KEY_BYTES);
        assert_eq!(
            attester_keys_from_env_str(&format!("v0:{key}, v1:{}", key.to_uppercase()))
                .unwrap()
                .len(),
            2
        );
        assert!(attester_keys_from_env_str(&format!("v0:{key},v0:{key}")).is_err());
        assert!(attester_keys_from_env_str("v0:abcd").is_err());
        assert!(attester_keys_from_env_str(&key).is_err());
    }

    #[test]
    fn attestation_key_survives_restart() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("attestation_key_slhdsa128s.bin");
        let created = load_or_create_attestation_key(&path).unwrap();
        let loaded = load_or_create_attestation_key(&path).unwrap();
        assert_eq!(created.public_key(), loaded.public_key());
        let signature = loaded.sign(b"restart").unwrap();
        assert!(created.verify(b"restart", &signature).unwrap());
    }
}
