use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::consensus::bft::quorum::{QuorumValidator, SignatureVerifier};
use crate::consensus::bft::types::BftPhase;
use crate::consensus::bft::validator_registry::{RegistryVerifier, ValidatorRegistry};
use crate::crypto::hasher::HashAlgorithm;
use crate::mining::{block_hash_with, merkle_leaf, merkle_levels, merkle_node};
use crate::storage::traits::{Block, BlockAttestation, Transaction};
use crate::storage::BlockStore;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MerkleStep {
    pub sibling: String,
    pub sibling_is_left: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockReceipt {
    pub transaction: Transaction,
    pub merkle_path: Vec<MerkleStep>,
    pub block: Block,
    pub attestations: Vec<BlockAttestation>,
}

#[derive(Clone)]
pub struct TrustAnchors {
    pub epoch: u64,
    pub validators: ValidatorRegistry,
    pub attester_keys: HashMap<String, String>,
}

struct SlhDsaAttesters<'a>(&'a HashMap<String, String>);

impl SignatureVerifier for SlhDsaAttesters<'_> {
    fn verify(&self, attester_id: &str, payload: &[u8], signature: &[u8]) -> bool {
        self.0.get(attester_id).is_some_and(|public_key| {
            crate::signature::verify::verify_slhdsa128s(
                public_key,
                payload,
                &hex::encode(signature),
            )
        })
    }
}

pub fn build_receipt(store: &dyn BlockStore, transaction_id: &str) -> Result<BlockReceipt, String> {
    let height = store
        .read_transaction(transaction_id)
        .map_err(|e| format!("transaction {transaction_id} not stored: {e}"))?
        .block_height;
    let mut block = store
        .read_block(height)
        .map_err(|e| format!("block {height} not stored: {e}"))?;
    let index = block
        .transaction_data
        .iter()
        .position(|tx| tx.id == transaction_id)
        .ok_or_else(|| format!("block {height} does not carry transaction {transaction_id}"))?;
    let merkle_path = merkle_path(block.hash_algorithm, &block.transaction_data, index);
    let transaction = block.transaction_data.swap_remove(index);
    block.transaction_data.clear();
    let attestations = store
        .block_attestations(height)
        .map_err(|e| format!("attestations of block {height}: {e}"))?;
    Ok(BlockReceipt {
        transaction,
        merkle_path,
        block,
        attestations,
    })
}

fn merkle_path(
    algorithm: HashAlgorithm,
    transactions: &[Transaction],
    mut index: usize,
) -> Vec<MerkleStep> {
    let levels = merkle_levels(algorithm, transactions);
    let mut path = Vec::new();
    for level in &levels[..levels.len() - 1] {
        let sibling = level.get(index ^ 1).unwrap_or(&level[index]);
        path.push(MerkleStep {
            sibling: hex::encode(sibling),
            sibling_is_left: index % 2 == 1,
        });
        index /= 2;
    }
    path
}

pub fn verify_commit_qc<V: SignatureVerifier>(
    block: &Block,
    quorum: &QuorumValidator<V>,
) -> Result<[u8; 32], String> {
    let qc = block
        .commit_qc
        .as_ref()
        .ok_or_else(|| format!("block {} carries no commit QC", block.height))?;
    let certified_hash = block_hash_with(block.hash_algorithm, block);
    if qc.phase != BftPhase::Commit || qc.block_hash != certified_hash {
        return Err(format!(
            "commit QC does not certify block {} in the Commit phase",
            block.height
        ));
    }
    quorum
        .validate_qc(qc)
        .map_err(|e| format!("ML-DSA commit QC of block {}: {e:?}", block.height))?;
    Ok(certified_hash)
}

pub fn verify_receipt(receipt: &BlockReceipt, anchors: &TrustAnchors) -> Result<(), String> {
    if anchors.validators.is_empty() || anchors.attester_keys.is_empty() {
        return Err("trust anchors must name both ML-DSA validators and SLH-DSA attesters".into());
    }
    let block = &receipt.block;
    let algorithm = block.hash_algorithm;
    let mut node = merkle_leaf(algorithm, &receipt.transaction);
    for step in &receipt.merkle_path {
        let sibling: [u8; 32] = hex::decode(&step.sibling)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| format!("merkle sibling {} is not 32 bytes of hex", step.sibling))?;
        node = if step.sibling_is_left {
            merkle_node(algorithm, &sibling, &node)
        } else {
            merkle_node(algorithm, &node, &sibling)
        };
    }
    if node != block.merkle_root {
        return Err(format!(
            "transaction {} does not lead to the merkle root of block {}",
            receipt.transaction.id, block.height
        ));
    }

    let certified_hash = verify_commit_qc(block, &anchors.commit_quorum())?;
    let attested = anchors.valid_seals(block.height, &certified_hash, &receipt.attestations);
    let threshold = anchors.seal_threshold();
    if attested.len() < threshold {
        return Err(format!(
            "block {} has {} valid SLH-DSA attestations, {threshold} required",
            block.height,
            attested.len()
        ));
    }
    Ok(())
}

impl TrustAnchors {
    pub fn commit_quorum(&self) -> QuorumValidator<RegistryVerifier> {
        QuorumValidator::new(
            self.validators.validator_ids(),
            RegistryVerifier::new(Arc::new(self.validators.clone())).in_epoch(self.epoch),
        )
    }

    pub fn seal_threshold(&self) -> usize {
        QuorumValidator::new(
            self.attester_keys.keys().cloned().collect(),
            SlhDsaAttesters(&self.attester_keys),
        )
        .quorum_threshold()
    }

    pub fn valid_seals(
        &self,
        height: u64,
        certified_hash: &[u8; 32],
        attestations: &[BlockAttestation],
    ) -> Vec<BlockAttestation> {
        let attesters = SlhDsaAttesters(&self.attester_keys);
        let mut sealers = HashSet::new();
        attestations
            .iter()
            .filter(|a| a.height == height)
            .filter(|a| attesters.verify(&a.validator_id, certified_hash, &a.signature))
            .filter(|a| sealers.insert(a.validator_id.clone()))
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::bft::types::{QuorumCertificate, VoteMessage};
    use crate::identity::signing::{MlDsaSigningProvider, SigningProvider, SlhDsaSigningProvider};
    use crate::mining::{block_hash, persist_block, transactions_merkle_root};
    use crate::storage::MemoryStore;
    use std::sync::OnceLock;

    const VALIDATORS: [&str; 4] = ["v0", "v1", "v2", "v3"];

    fn transaction(id: &str) -> Transaction {
        Transaction {
            id: id.into(),
            block_height: 0,
            timestamp: 1_796_000_000,
            input_did: "did:goya:issuer".into(),
            output_recipient: "did:goya:holder".into(),
            amount: 0,
            state: "pending".into(),
            fee: 0,
            payload: None,
        }
    }

    struct Network {
        voters: Vec<MlDsaSigningProvider>,
        attesters: Vec<SlhDsaSigningProvider>,
        anchors: TrustAnchors,
        receipt: BlockReceipt,
    }

    fn block_with(transaction_ids: [&str; 3]) -> Block {
        let transactions: Vec<_> = transaction_ids.into_iter().map(transaction).collect();
        Block {
            height: 5,
            timestamp: 1_796_000_100,
            parent_hash: [9u8; 32],
            merkle_root: transactions_merkle_root(&transactions),
            transactions: transactions.iter().map(|tx| tx.id.clone()).collect(),
            proposer: "v0".into(),
            signature: vec![],
            signature_algorithm: Default::default(),
            endorsements: vec![],
            secondary_signature: None,
            secondary_signature_algorithm: None,
            hash_algorithm: Default::default(),
            orderer_signature: None,
            commit_qc: None,
            transaction_data: transactions,
        }
    }

    fn commit_qc(voters: &[MlDsaSigningProvider], block: &Block) -> QuorumCertificate {
        let certified = block_hash(block);
        let votes = VALIDATORS[..3]
            .iter()
            .zip(voters)
            .map(|(id, voter)| VoteMessage {
                block_hash: certified,
                round: 2,
                phase: BftPhase::Commit,
                voter_id: id.to_string(),
                signature: voter
                    .sign(&VoteMessage::signing_payload_in(
                        0,
                        BftPhase::Commit,
                        &certified,
                        2,
                        id,
                    ))
                    .unwrap(),
            })
            .collect();
        QuorumCertificate::new(BftPhase::Commit, certified, 2, votes).unwrap()
    }

    fn attest(attesters: &[SlhDsaSigningProvider], block: &Block) -> Vec<BlockAttestation> {
        attest_hash(attesters, block, &block_hash(block))
    }

    fn attest_hash(
        attesters: &[SlhDsaSigningProvider],
        block: &Block,
        signed_hash: &[u8],
    ) -> Vec<BlockAttestation> {
        VALIDATORS
            .iter()
            .zip(attesters)
            .map(|(id, attester)| BlockAttestation {
                height: block.height,
                validator_id: id.to_string(),
                signature: attester.sign(signed_hash).unwrap(),
            })
            .collect()
    }

    fn receipt_for(
        block: &Block,
        attestations: &[BlockAttestation],
        transaction_id: &str,
    ) -> BlockReceipt {
        let store = MemoryStore::new();
        persist_block(&store, block).unwrap();
        for attestation in attestations {
            store.write_block_attestation(attestation).unwrap();
        }
        build_receipt(&store, transaction_id).unwrap()
    }

    fn network() -> &'static Network {
        static NETWORK: OnceLock<Network> = OnceLock::new();
        NETWORK.get_or_init(|| {
            let voters: Vec<_> = VALIDATORS
                .iter()
                .map(|_| MlDsaSigningProvider::generate())
                .collect();
            let attesters: Vec<_> = VALIDATORS
                .iter()
                .map(|_| SlhDsaSigningProvider::generate())
                .collect();
            let mut block = block_with(["notarize:a", "notarize:b", "notarize:c"]);
            block.commit_qc = Some(commit_qc(&voters, &block));
            let receipt = receipt_for(&block, &attest(&attesters, &block), "notarize:c");
            let anchors = TrustAnchors {
                epoch: 0,
                validators: ValidatorRegistry::from_map(
                    VALIDATORS
                        .iter()
                        .map(|id| id.to_string())
                        .zip(voters.iter().map(|v| v.public_key()))
                        .collect(),
                ),
                attester_keys: VALIDATORS
                    .iter()
                    .map(|id| id.to_string())
                    .zip(attesters.iter().map(|a| hex::encode(a.public_key())))
                    .collect(),
            };
            Network {
                voters,
                attesters,
                anchors,
                receipt,
            }
        })
    }

    fn committed_receipt() -> (&'static BlockReceipt, &'static TrustAnchors) {
        let network = network();
        (&network.receipt, &network.anchors)
    }

    fn forged_block() -> Block {
        block_with(["notarize:a", "notarize:forged", "notarize:c"])
    }

    fn offline_copy(receipt: &BlockReceipt) -> BlockReceipt {
        serde_json::from_str(&serde_json::to_string(receipt).unwrap()).unwrap()
    }

    #[test]
    fn receipt_verifies_offline_after_a_json_roundtrip() {
        let (receipt, anchors) = committed_receipt();
        assert_eq!(receipt.merkle_path.len(), 2);
        assert!(receipt.block.transaction_data.is_empty());
        verify_receipt(&offline_copy(receipt), anchors).unwrap();
    }

    #[test]
    fn any_flipped_bit_rejects_the_receipt() {
        let (receipt, anchors) = committed_receipt();
        let tampers: [fn(&mut BlockReceipt); 6] = [
            |r| r.transaction.output_recipient.push('x'),
            |r| r.merkle_path[0].sibling = "00".repeat(32),
            |r| r.block.merkle_root[0] ^= 1,
            |r| r.block.timestamp += 1,
            |r| r.block.commit_qc.as_mut().unwrap().votes[0].signature[0] ^= 1,
            |r| {
                r.attestations
                    .iter_mut()
                    .take(2)
                    .for_each(|a| a.signature[0] ^= 1)
            },
        ];
        for (case, tamper) in tampers.iter().enumerate() {
            let mut forged = offline_copy(receipt);
            tamper(&mut forged);
            assert!(
                verify_receipt(&forged, anchors).is_err(),
                "tamper case {case} was accepted"
            );
        }
    }

    #[test]
    fn receipt_needs_three_of_four_attestations() {
        let (receipt, anchors) = committed_receipt();
        let mut three = offline_copy(receipt);
        three.attestations.truncate(3);
        verify_receipt(&three, anchors).unwrap();
        let mut two = offline_copy(receipt);
        two.attestations.truncate(2);
        assert!(verify_receipt(&two, anchors).is_err());
        let mut duplicated = offline_copy(receipt);
        duplicated.attestations = vec![two.attestations[0].clone(); 4];
        assert!(verify_receipt(&duplicated, anchors).is_err());
    }

    #[test]
    fn attestations_must_sign_the_hash_the_commit_qc_certifies() {
        let network = network();
        let block = &network.receipt.block;
        let short_hash = crate::ordering::block_hash_for_signing(block);
        let mut receipt = offline_copy(&network.receipt);
        receipt.attestations = attest_hash(&network.attesters, block, &short_hash);

        let rejection = verify_receipt(&receipt, &network.anchors).unwrap_err();
        assert!(rejection.contains("0 valid SLH-DSA"), "{rejection}");
    }

    #[test]
    fn empty_trust_anchors_accept_nothing() {
        let (receipt, _) = committed_receipt();
        let anchors = TrustAnchors {
            epoch: 0,
            validators: ValidatorRegistry::from_map(HashMap::new()),
            attester_keys: HashMap::new(),
        };
        assert!(verify_receipt(receipt, &anchors).is_err());
    }

    #[test]
    fn broken_ml_dsa_alone_cannot_forge_a_receipt() {
        let network = network();
        let mut forged = forged_block();
        forged.commit_qc = Some(commit_qc(&network.voters, &forged));
        let replayed = receipt_for(&forged, &network.receipt.attestations, "notarize:forged");
        let unattested = receipt_for(&forged, &[], "notarize:forged");

        for receipt in [&replayed, &unattested] {
            let rejection = verify_receipt(receipt, &network.anchors).unwrap_err();
            assert!(rejection.contains("SLH-DSA"), "{rejection}");
        }
    }

    #[test]
    fn broken_slh_dsa_alone_cannot_forge_a_receipt() {
        let network = network();
        let mut forged = forged_block();
        forged.commit_qc = network.receipt.block.commit_qc.clone();
        let receipt = receipt_for(
            &forged,
            &attest(&network.attesters, &forged),
            "notarize:forged",
        );

        let rejection = verify_receipt(&receipt, &network.anchors).unwrap_err();
        assert!(rejection.contains("commit QC"), "{rejection}");
    }

    #[test]
    fn only_breaking_both_families_forges_a_receipt() {
        let network = network();
        let mut forged = forged_block();
        forged.commit_qc = Some(commit_qc(&network.voters, &forged));
        let receipt = receipt_for(
            &forged,
            &attest(&network.attesters, &forged),
            "notarize:forged",
        );

        verify_receipt(&receipt, &network.anchors).unwrap();
    }
}
