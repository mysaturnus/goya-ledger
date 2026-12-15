use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::consensus::bft::quorum::{QuorumValidator, MIN_BFT_VALIDATORS};
use crate::consensus::bft::validator_registry::{RegistryVerifier, ValidatorRegistry};
use crate::consensus::epochs::Epoch;
use crate::signature::verify::{verify_mldsa65, verify_slhdsa128s};
use crate::storage::traits::{Block, BlockStore, Transaction, TxPayload};

pub const QUORUM_DOMAIN: &[u8] = b"GOYA-VALSET-CHANGE-V1";
pub const POSSESSION_DOMAIN: &[u8] = b"GOYA-VALSET-POSSESSION-V1";
pub const MIN_ACTIVATION_DELAY: u64 = 3;
pub const MAX_ACTIVATION_DELAY: u64 = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoiningValidator {
    pub id: String,
    pub vote_key: String,
    pub attestation_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorSetChange {
    pub chain_id: String,
    pub epoch: u64,
    pub activation_height: u64,
    pub removed: Vec<String>,
    pub added: Vec<JoiningValidator>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PossessionProof {
    pub vote_signature: String,
    pub attestation_signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedValidatorSetChange {
    pub change: ValidatorSetChange,
    pub quorum_signatures: BTreeMap<String, String>,
    pub possession_proofs: BTreeMap<String, PossessionProof>,
}

impl ValidatorSetChange {
    pub fn signed_bytes(&self, domain: &[u8]) -> Vec<u8> {
        fn push(out: &mut Vec<u8>, part: &[u8]) {
            out.extend_from_slice(&(part.len() as u64).to_le_bytes());
            out.extend_from_slice(part);
        }
        let mut out = domain.to_vec();
        push(&mut out, self.chain_id.as_bytes());
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.activation_height.to_le_bytes());
        out.extend_from_slice(&(self.removed.len() as u64).to_le_bytes());
        for id in &self.removed {
            push(&mut out, id.as_bytes());
        }
        out.extend_from_slice(&(self.added.len() as u64).to_le_bytes());
        for joining in &self.added {
            push(&mut out, joining.id.as_bytes());
            push(&mut out, joining.vote_key.as_bytes());
            push(&mut out, joining.attestation_key.as_bytes());
        }
        out
    }
}

pub fn chain_id(store: &dyn BlockStore) -> Result<String, String> {
    store
        .read_block(0)
        .map(|genesis| hex::encode(crate::mining::block_hash(&genesis)))
        .map_err(|e| format!("reading the genesis block: {e}"))
}

pub fn changes_enabled_on(chain_id: &str) -> bool {
    crate::storage::chain_state::MAINNET_STATE_CHECKPOINTS
        .iter()
        .all(|checkpoint| checkpoint.genesis_hash != chain_id)
}

pub fn refuse_switched_off(
    store: &dyn BlockStore,
    transactions: &[Transaction],
) -> Result<(), String> {
    let carries_change = transactions
        .iter()
        .any(|tx| matches!(tx.payload, Some(TxPayload::ChangeValidatorSet(_))));
    if carries_change && !changes_enabled_on(&chain_id(store)?) {
        return Err("validator set changes are switched off on this chain".to_string());
    }
    Ok(())
}

pub fn refuse_block_switched_off(store: &dyn BlockStore, block: &Block) -> Result<(), String> {
    refuse_switched_off(store, &block.transaction_data)
        .map_err(|reason| format!("block {}: {reason}", block.height))
}

pub fn known_epochs(store: &dyn BlockStore) -> Result<Vec<(u64, Epoch)>, String> {
    let genesis = store
        .read_genesis_epoch()
        .map_err(|e| format!("reading the pinned epoch 0: {e}"))?
        .ok_or("no epoch 0 is pinned in this store")?;
    let recorded = store
        .validator_epochs()
        .map_err(|e| format!("reading recorded validator epochs: {e}"))?;
    Ok(std::iter::once((0, genesis)).chain(recorded).collect())
}

fn quorum_of(epoch: &Epoch) -> QuorumValidator<RegistryVerifier> {
    QuorumValidator::new(
        epoch.validator_ids.clone(),
        RegistryVerifier::new(Arc::new(ValidatorRegistry::from_map(HashMap::new()))),
    )
}

pub fn check_change(
    store: &dyn BlockStore,
    signed: &SignedValidatorSetChange,
    block_height: u64,
) -> Result<(u64, Epoch), String> {
    let chain = chain_id(store)?;
    if !changes_enabled_on(&chain) {
        return Err("validator set changes are switched off on this chain".to_string());
    }
    let change = &signed.change;
    if change.chain_id != chain {
        return Err(format!(
            "the change is signed for chain {}, this chain is {chain}",
            change.chain_id
        ));
    }
    let epochs = known_epochs(store)?;
    let current = epochs.last().map_or(0, |(number, _)| *number);
    if change.epoch != current + 1 {
        return Err(format!(
            "the change names epoch {}, the next epoch is {}",
            change.epoch,
            current + 1
        ));
    }
    if let Some((pending, epoch)) = epochs
        .iter()
        .find(|(_, epoch)| epoch.activation_height > block_height)
    {
        return Err(format!(
            "epoch {pending} is still pending activation at height {}",
            epoch.activation_height
        ));
    }
    let earliest = block_height + MIN_ACTIVATION_DELAY;
    let latest = block_height + MAX_ACTIVATION_DELAY;
    if !(earliest..=latest).contains(&change.activation_height) {
        return Err(format!(
            "activation height {} is outside {earliest}..={latest} for a change committed at {block_height}",
            change.activation_height
        ));
    }
    let active = &epochs
        .iter()
        .rev()
        .find(|(_, epoch)| epoch.activation_height <= block_height)
        .ok_or("no epoch is active at this height")?
        .1;
    require_quorum(active, signed)?;
    let next = next_epoch(active, change)?;
    require_fresh_keys(&epochs, change)?;
    require_possession(signed)?;
    Ok((change.epoch, next))
}

pub fn apply_change(
    store: &dyn BlockStore,
    signed: &SignedValidatorSetChange,
    block_height: u64,
) -> Result<(), String> {
    let (number, epoch) = check_change(store, signed, block_height)?;
    store
        .write_validator_epoch(number, &epoch)
        .map_err(|e| format!("recording epoch {number}: {e}"))
}

fn require_quorum(active: &Epoch, signed: &SignedValidatorSetChange) -> Result<(), String> {
    let message = signed.change.signed_bytes(QUORUM_DOMAIN);
    for (id, signature) in &signed.quorum_signatures {
        let key = active
            .vote_keys
            .get(id)
            .ok_or_else(|| format!("{id} is not a validator of the active epoch"))?;
        if !verify_mldsa65(key, &message, signature) {
            return Err(format!("the quorum signature of {id} does not verify"));
        }
    }
    let threshold = quorum_of(active).quorum_threshold();
    if signed.quorum_signatures.len() < threshold {
        return Err(format!(
            "{} validator signatures, {threshold} required",
            signed.quorum_signatures.len()
        ));
    }
    Ok(())
}

fn next_epoch(active: &Epoch, change: &ValidatorSetChange) -> Result<Epoch, String> {
    let removed: BTreeSet<&str> = change.removed.iter().map(String::as_str).collect();
    let joining: BTreeMap<&str, &JoiningValidator> = change
        .added
        .iter()
        .map(|joining| (joining.id.as_str(), joining))
        .collect();
    if removed.len() != change.removed.len() || joining.len() != change.added.len() {
        return Err("the change names a validator twice".to_string());
    }
    if let Some(unknown) = removed
        .iter()
        .find(|id| !active.validator_ids.iter().any(|member| member == *id))
    {
        return Err(format!("{unknown} is not a validator of the active epoch"));
    }
    if let Some(present) = joining.keys().find(|id| {
        active.validator_ids.iter().any(|member| member == *id) && !removed.contains(*id)
    }) {
        return Err(format!(
            "{present} is already a validator and is not being replaced"
        ));
    }
    let joining_ids: BTreeSet<&str> = joining.keys().copied().collect();
    let changes = removed.union(&joining_ids).count();
    let tolerated = quorum_of(active).max_faulty();
    if changes > tolerated {
        return Err(format!(
            "{changes} validator changes in one epoch, at most {tolerated}"
        ));
    }
    let kept_or_replaced = active
        .validator_ids
        .iter()
        .filter(|id| !removed.contains(id.as_str()) || joining.contains_key(id.as_str()));
    let appended = change
        .added
        .iter()
        .map(|joining| &joining.id)
        .filter(|id| !active.validator_ids.contains(id));
    let validator_ids: Vec<String> = kept_or_replaced.chain(appended).cloned().collect();
    if validator_ids.len() < MIN_BFT_VALIDATORS {
        return Err(format!(
            "the next epoch would have {} validators, at least {MIN_BFT_VALIDATORS} required",
            validator_ids.len()
        ));
    }
    let mut vote_keys = BTreeMap::new();
    let mut attester_keys = BTreeMap::new();
    for id in &validator_ids {
        let (vote_key, attestation_key) = match joining.get(id.as_str()) {
            Some(joining) => (
                joining.vote_key.to_lowercase(),
                joining.attestation_key.to_lowercase(),
            ),
            None => (
                active.vote_keys.get(id).cloned().unwrap_or_default(),
                active.attester_keys.get(id).cloned().unwrap_or_default(),
            ),
        };
        vote_keys.insert(id.clone(), vote_key);
        attester_keys.insert(id.clone(), attestation_key);
    }
    Ok(Epoch {
        activation_height: change.activation_height,
        block_signers: vote_keys.values().cloned().collect(),
        validator_ids,
        vote_keys,
        attester_keys,
    })
}

fn require_fresh_keys(epochs: &[(u64, Epoch)], change: &ValidatorSetChange) -> Result<(), String> {
    let known: BTreeSet<String> = epochs
        .iter()
        .flat_map(|(_, epoch)| epoch.vote_keys.values().chain(epoch.attester_keys.values()))
        .map(|key| key.to_lowercase())
        .collect();
    let mut fresh = BTreeSet::new();
    for joining in &change.added {
        for key in [&joining.vote_key, &joining.attestation_key] {
            if known.contains(&key.to_lowercase()) || !fresh.insert(key.to_lowercase()) {
                return Err(format!(
                    "{} brings a key that already served in this chain or repeats one",
                    joining.id
                ));
            }
        }
    }
    Ok(())
}

fn require_possession(signed: &SignedValidatorSetChange) -> Result<(), String> {
    let message = signed.change.signed_bytes(POSSESSION_DOMAIN);
    for joining in &signed.change.added {
        let proof = signed
            .possession_proofs
            .get(&joining.id)
            .ok_or_else(|| format!("{} brings no proof of possession", joining.id))?;
        if !verify_mldsa65(&joining.vote_key, &message, &proof.vote_signature) {
            return Err(format!(
                "{} does not prove possession of its ML-DSA vote key",
                joining.id
            ));
        }
        if !verify_slhdsa128s(
            &joining.attestation_key,
            &message,
            &proof.attestation_signature,
        ) {
            return Err(format!(
                "{} does not prove possession of its SLH-DSA attestation key",
                joining.id
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
