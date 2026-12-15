use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::consensus::epochs::EpochSchedule;
use crate::consensus::receipt::{verify_commit_qc, TrustAnchors};
use crate::storage::traits::{Block, BlockAttestation, BlockStore};

const PENDING_LIFETIME: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    Known,
    Admitted,
    AwaitingSeals,
}

pub fn admit_block(
    store: &dyn BlockStore,
    block: &Block,
    trusted_signers: &[String],
    proof: Option<(&TrustAnchors, &[BlockAttestation])>,
) -> Result<Admission, String> {
    let is_known = store
        .block_exists(block.height)
        .map_err(|e| format!("failed to check local block {}: {e}", block.height))?;
    if is_known {
        return Ok(Admission::Known);
    }
    crate::ordering::validate_incoming_block(block, store, trusted_signers)?;
    let seals = match proof {
        Some((anchors, attestations)) if block.height > proof_floor(store)? => {
            let certified_hash = verify_commit_qc(block, &anchors.commit_quorum())?;
            let seals = anchors.valid_seals(block.height, &certified_hash, attestations);
            if seals.len() < anchors.seal_threshold() {
                return Ok(Admission::AwaitingSeals);
            }
            seals
        }
        _ => Vec::new(),
    };
    crate::mining::persist_block(store, block)?;
    for seal in &seals {
        store.write_block_attestation(seal).map_err(|e| {
            format!(
                "storing seal of block {} by {}: {e}",
                block.height, seal.validator_id
            )
        })?;
    }
    Ok(Admission::Admitted)
}

pub fn proof_floor(store: &dyn BlockStore) -> Result<u64, String> {
    let genesis_hash = store
        .read_block(0)
        .map(|genesis| hex::encode(crate::mining::block_hash(&genesis)))
        .map_err(|e| format!("reading genesis to find the sealed checkpoint: {e}"))?;
    Ok(crate::storage::chain_state::MAINNET_STATE_CHECKPOINTS
        .iter()
        .filter(|checkpoint| checkpoint.genesis_hash == genesis_hash)
        .map(|checkpoint| checkpoint.height)
        .max()
        .unwrap_or(0))
}

fn certified_hash(block: &Block) -> [u8; 32] {
    crate::mining::block_hash_with(block.hash_algorithm, block)
}

struct PendingBlock {
    block: Block,
    seals: Vec<BlockAttestation>,
    held_at: Instant,
}

#[derive(Default)]
struct PendingBlocks {
    by_height: BTreeMap<u64, PendingBlock>,
    conflicted: BTreeSet<u64>,
}

pub struct AdmissionGate {
    pub schedule: Arc<EpochSchedule>,
    store: Arc<dyn BlockStore>,
    pending: Mutex<PendingBlocks>,
}

impl AdmissionGate {
    pub fn new(schedule: Arc<EpochSchedule>, store: Arc<dyn BlockStore>) -> Self {
        Self {
            schedule,
            store,
            pending: Mutex::default(),
        }
    }

    pub fn admitted_signers_at_tip(&self) -> Result<Vec<String>, String> {
        Ok(self.schedule.admitted_signers_at(self.latest_height()? + 1))
    }

    pub fn admit_synced(
        &self,
        block: &Block,
        attestations: &[BlockAttestation],
    ) -> Result<Admission, String> {
        let anchors = self.schedule.anchors_at(block.height);
        admit_block(
            self.store.as_ref(),
            block,
            &self.schedule.block_signers_at(block.height),
            Some((&anchors, attestations)),
        )
    }

    pub fn admit_gossiped(&self, block: &Block, now: Instant) -> Result<Admission, String> {
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        self.forget_settled(&mut pending, now)?;
        if pending.conflicted.contains(&block.height) {
            return Err(format!(
                "block {} conflicts with another certified block at that height; only sync can settle it",
                block.height
            ));
        }
        let admission = self.admit_synced(block, &[])?;
        if admission == Admission::AwaitingSeals {
            self.hold(&mut pending, block, now)?;
        }
        Ok(admission)
    }

    pub fn offer_seal(&self, seal: &BlockAttestation, now: Instant) -> Result<bool, String> {
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        self.forget_settled(&mut pending, now)?;
        let Some(held) = pending.by_height.get_mut(&seal.height) else {
            return Ok(false);
        };
        let is_new_signer = !held
            .seals
            .iter()
            .any(|s| s.validator_id == seal.validator_id);
        let verified = self.schedule.anchors_at(seal.height).valid_seals(
            seal.height,
            &certified_hash(&held.block),
            std::slice::from_ref(seal),
        );
        if !is_new_signer || verified.is_empty() {
            return Ok(false);
        }
        held.seals.extend(verified);
        let admission = self.admit_synced(&held.block, &held.seals);
        if admission != Ok(Admission::AwaitingSeals) {
            pending.by_height.remove(&seal.height);
        }
        admission.map(|admission| admission == Admission::Admitted)
    }

    fn hold(&self, pending: &mut PendingBlocks, block: &Block, now: Instant) -> Result<(), String> {
        match pending.by_height.get(&block.height) {
            Some(held) if certified_hash(&held.block) != certified_hash(block) => {
                pending.by_height.remove(&block.height);
                pending.conflicted.insert(block.height);
                Err(format!(
                    "two certified blocks at height {}: neither is admitted by gossip",
                    block.height
                ))
            }
            Some(_) => Ok(()),
            None => {
                pending.by_height.insert(
                    block.height,
                    PendingBlock {
                        block: block.clone(),
                        seals: Vec::new(),
                        held_at: now,
                    },
                );
                Ok(())
            }
        }
    }

    fn forget_settled(&self, pending: &mut PendingBlocks, now: Instant) -> Result<(), String> {
        let tip = self.latest_height()?;
        pending.by_height.retain(|&height, held| {
            height > tip && now.duration_since(held.held_at) < PENDING_LIFETIME
        });
        pending.conflicted.retain(|&height| height > tip);
        Ok(())
    }

    fn latest_height(&self) -> Result<u64, String> {
        self.store
            .get_latest_height()
            .map_err(|e| format!("reading the local tip: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::bft::types::{BftPhase, QuorumCertificate, VoteMessage};
    use crate::consensus::bft::validator_registry::ValidatorRegistry;
    use crate::identity::signing::{
        MlDsaSigningProvider, SigningAlgorithm, SigningProvider, SlhDsaSigningProvider,
    };
    use crate::mining::block_hash;
    use crate::storage::MemoryStore;
    use std::sync::OnceLock;

    const VALIDATORS: [&str; 4] = ["v0", "v1", "v2", "v3"];

    struct Keys {
        voters: Vec<MlDsaSigningProvider>,
        attesters: Vec<SlhDsaSigningProvider>,
    }

    fn keys() -> &'static Keys {
        static KEYS: OnceLock<Keys> = OnceLock::new();
        KEYS.get_or_init(|| Keys {
            voters: VALIDATORS
                .iter()
                .map(|_| MlDsaSigningProvider::generate())
                .collect(),
            attesters: VALIDATORS
                .iter()
                .map(|_| SlhDsaSigningProvider::generate())
                .collect(),
        })
    }

    fn anchors() -> TrustAnchors {
        TrustAnchors {
            epoch: 0,
            validators: ValidatorRegistry::from_map(
                VALIDATORS
                    .iter()
                    .map(|id| id.to_string())
                    .zip(keys().voters.iter().map(|v| v.public_key()))
                    .collect(),
            ),
            attester_keys: VALIDATORS
                .iter()
                .map(|id| id.to_string())
                .zip(keys().attesters.iter().map(|a| hex::encode(a.public_key())))
                .collect(),
        }
    }

    fn trusted_signers() -> Vec<String> {
        vec![hex::encode(keys().voters[0].public_key())]
    }

    fn epoch_zero() -> crate::consensus::epochs::Epoch {
        crate::consensus::epochs::Epoch {
            activation_height: 0,
            validator_ids: VALIDATORS.iter().map(|id| id.to_string()).collect(),
            vote_keys: VALIDATORS
                .iter()
                .map(|id| id.to_string())
                .zip(keys().voters.iter().map(|v| hex::encode(v.public_key())))
                .collect(),
            attester_keys: anchors().attester_keys.into_iter().collect(),
            block_signers: trusted_signers().into_iter().collect(),
        }
    }

    fn unsigned_block(height: u64, parent_hash: [u8; 32], timestamp: u64) -> Block {
        Block {
            height,
            timestamp,
            parent_hash,
            merkle_root: crate::mining::transactions_merkle_root(&[]),
            transactions: vec![],
            proposer: "v0".into(),
            signature: vec![],
            signature_algorithm: SigningAlgorithm::MlDsa65,
            endorsements: vec![],
            secondary_signature: None,
            secondary_signature_algorithm: None,
            hash_algorithm: Default::default(),
            orderer_signature: None,
            commit_qc: None,
            transaction_data: vec![],
        }
    }

    fn signed_block(store: &dyn BlockStore, timestamp: u64) -> Block {
        let tip = store.get_latest_height().unwrap();
        let parent = store.read_block(tip).unwrap();
        let mut block = unsigned_block(tip + 1, block_hash(&parent), timestamp);
        block.signature = keys().voters[0]
            .sign(&crate::ordering::block_hash_for_signing(&block))
            .unwrap();
        block
    }

    fn commit_qc(block: &Block, signers: [usize; 3]) -> QuorumCertificate {
        let certified = block_hash(block);
        let votes = VALIDATORS[..3]
            .iter()
            .zip(signers)
            .map(|(id, signer)| VoteMessage {
                block_hash: certified,
                round: 7,
                phase: BftPhase::Commit,
                voter_id: id.to_string(),
                signature: keys().voters[signer]
                    .sign(&VoteMessage::signing_payload_in(
                        0,
                        BftPhase::Commit,
                        &certified,
                        7,
                        id,
                    ))
                    .unwrap(),
            })
            .collect();
        QuorumCertificate::new(BftPhase::Commit, certified, 7, votes).unwrap()
    }

    fn certified_block(store: &dyn BlockStore, timestamp: u64) -> Block {
        let mut block = signed_block(store, timestamp);
        block.commit_qc = Some(commit_qc(&block, [0, 1, 2]));
        block
    }

    fn seals(block: &Block, count: usize) -> Vec<BlockAttestation> {
        VALIDATORS[..count]
            .iter()
            .zip(&keys().attesters)
            .map(|(id, attester)| BlockAttestation {
                height: block.height,
                validator_id: id.to_string(),
                signature: attester.sign(&block_hash(block)).unwrap(),
            })
            .collect()
    }

    fn gate() -> (AdmissionGate, Arc<MemoryStore>) {
        let store = Arc::new(MemoryStore::new());
        store
            .write_block(&unsigned_block(0, [0u8; 32], 1_796_000_000))
            .unwrap();
        let schedule = EpochSchedule::pinned_in(store.clone(), epoch_zero()).unwrap();
        let gate = AdmissionGate::new(Arc::new(schedule), store.clone());
        (gate, store)
    }

    #[test]
    fn a_certified_block_with_three_seals_is_admitted_with_its_seals() {
        let (gate, store) = gate();
        let block = certified_block(store.as_ref(), 1_796_000_100);

        let admission = gate.admit_synced(&block, &seals(&block, 3));

        assert_eq!(admission, Ok(Admission::Admitted));
        assert_eq!(store.block_attestations(1).unwrap().len(), 3);
        assert_eq!(gate.admit_synced(&block, &[]), Ok(Admission::Known));
    }

    #[test]
    fn a_block_with_one_ml_dsa_signature_and_no_commit_qc_is_rejected() {
        let (gate, store) = gate();
        let block = signed_block(store.as_ref(), 1_796_000_100);

        assert!(gate.admit_synced(&block, &[]).is_err());
        assert!(gate
            .admit_gossiped(&block, Instant::now())
            .unwrap_err()
            .contains("no commit QC"));
        assert!(!store.block_exists(1).unwrap());
    }

    #[test]
    fn a_commit_qc_signed_by_one_key_is_rejected_even_with_seals() {
        let (gate, store) = gate();
        let mut block = signed_block(store.as_ref(), 1_796_000_100);
        block.commit_qc = Some(commit_qc(&block, [0, 0, 0]));

        assert!(gate.admit_synced(&block, &seals(&block, 4)).is_err());
        assert!(!store.block_exists(1).unwrap());
    }

    #[test]
    fn sync_stops_at_a_certified_block_with_two_seals() {
        let (gate, store) = gate();
        let block = certified_block(store.as_ref(), 1_796_000_100);

        assert_eq!(
            gate.admit_synced(&block, &seals(&block, 2)),
            Ok(Admission::AwaitingSeals)
        );
        assert!(!store.block_exists(1).unwrap());
    }

    #[test]
    fn seals_signed_for_another_block_do_not_count() {
        let (gate, store) = gate();
        let block = certified_block(store.as_ref(), 1_796_000_100);
        let other = certified_block(store.as_ref(), 1_796_000_200);

        assert_eq!(
            gate.admit_synced(&block, &seals(&other, 4)),
            Ok(Admission::AwaitingSeals)
        );
    }

    #[test]
    fn a_gossiped_block_waits_for_its_third_valid_seal() {
        let (gate, store) = gate();
        let block = certified_block(store.as_ref(), 1_796_000_100);
        let now = Instant::now();
        let [first, second, third, _] =
            <[BlockAttestation; 4]>::try_from(seals(&block, 4)).unwrap();
        let mut forged = third.clone();
        forged.signature[0] ^= 1;

        assert_eq!(
            gate.admit_gossiped(&block, now),
            Ok(Admission::AwaitingSeals)
        );
        assert_eq!(gate.offer_seal(&first, now), Ok(false));
        assert_eq!(gate.offer_seal(&second, now), Ok(false));
        assert_eq!(gate.offer_seal(&forged, now), Ok(false));
        assert!(!store.block_exists(1).unwrap());
        assert_eq!(gate.offer_seal(&third, now), Ok(true));

        assert!(store.block_exists(1).unwrap());
        assert_eq!(store.block_attestations(1).unwrap().len(), 3);
    }

    #[test]
    fn a_held_block_is_dropped_after_its_lifetime() {
        let (gate, store) = gate();
        let block = certified_block(store.as_ref(), 1_796_000_100);
        let held_at = Instant::now();
        let late = held_at + PENDING_LIFETIME;
        let [first, second, third, _] =
            <[BlockAttestation; 4]>::try_from(seals(&block, 4)).unwrap();

        gate.admit_gossiped(&block, held_at).unwrap();
        gate.offer_seal(&first, held_at).unwrap();
        gate.offer_seal(&second, held_at).unwrap();

        assert_eq!(gate.offer_seal(&third, late), Ok(false));
        assert!(!store.block_exists(1).unwrap());
    }

    #[test]
    fn two_certified_blocks_at_one_height_are_never_admitted_by_gossip() {
        let (gate, store) = gate();
        let block = certified_block(store.as_ref(), 1_796_000_100);
        let rival = certified_block(store.as_ref(), 1_796_000_200);
        let now = Instant::now();

        gate.admit_gossiped(&block, now).unwrap();
        assert!(gate.admit_gossiped(&rival, now).is_err());
        for seal in seals(&block, 4).iter().chain(&seals(&rival, 4)) {
            assert_eq!(gate.offer_seal(seal, now), Ok(false));
        }
        assert!(gate.admit_gossiped(&block, now).is_err());

        assert!(!store.block_exists(1).unwrap());
    }

    #[test]
    fn without_a_mainnet_genesis_every_block_needs_the_proof() {
        let (_, store) = gate();
        assert_eq!(proof_floor(store.as_ref()), Ok(0));
    }
}
