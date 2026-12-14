use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::consensus::bft::validator_registry::{RegistryVerifier, ValidatorRegistry};
use crate::consensus::receipt::TrustAnchors;
use crate::storage::BlockStore;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Epoch {
    pub activation_height: u64,
    pub validator_ids: Vec<String>,
    pub vote_keys: BTreeMap<String, String>,
    pub attester_keys: BTreeMap<String, String>,
    pub block_signers: BTreeSet<String>,
}

impl Epoch {
    fn trust_anchors(&self) -> Result<TrustAnchors, String> {
        let vote_keys = self
            .vote_keys
            .iter()
            .map(|(id, key)| {
                hex::decode(key)
                    .map(|bytes| (id.clone(), bytes))
                    .map_err(|e| format!("vote key of {id} is not hex: {e}"))
            })
            .collect::<Result<_, _>>()?;
        Ok(TrustAnchors {
            validators: ValidatorRegistry::from_map(vote_keys),
            attester_keys: self.attester_keys.clone().into_iter().collect(),
        })
    }

    fn differing_fields(&self, other: &Epoch) -> Vec<&'static str> {
        [
            (
                "activation height",
                self.activation_height == other.activation_height,
            ),
            ("validator order", self.validator_ids == other.validator_ids),
            ("vote keys", self.vote_keys == other.vote_keys),
            ("attester keys", self.attester_keys == other.attester_keys),
            ("block signers", self.block_signers == other.block_signers),
        ]
        .into_iter()
        .filter(|(_, is_equal)| !is_equal)
        .map(|(field, _)| field)
        .collect()
    }
}

pub struct EpochSchedule {
    epochs: Vec<(Epoch, TrustAnchors)>,
}

impl EpochSchedule {
    pub fn starting_with(genesis: Epoch) -> Result<Self, String> {
        let anchors = genesis.trust_anchors()?;
        Ok(Self {
            epochs: vec![(genesis, anchors)],
        })
    }

    pub fn pinned_in(store: &dyn BlockStore, configured: Epoch) -> Result<Self, String> {
        let pinned = store
            .read_genesis_epoch()
            .map_err(|e| format!("reading the epoch 0 pinned in the store: {e}"))?;
        match pinned {
            None => store
                .write_genesis_epoch(&configured)
                .map_err(|e| format!("pinning epoch 0 in the store: {e}"))?,
            Some(pinned) if pinned != configured => {
                return Err(format!(
                    "the BFT configuration differs from the epoch 0 pinned in this store in: {}",
                    pinned.differing_fields(&configured).join(", ")
                ))
            }
            Some(_) => {}
        }
        Self::starting_with(configured)
    }

    pub fn epoch_at(&self, height: u64) -> &Epoch {
        &self.scheduled_at(height).0
    }

    pub fn anchors_at(&self, height: u64) -> &TrustAnchors {
        &self.scheduled_at(height).1
    }

    pub fn block_signers_at(&self, height: u64) -> Vec<String> {
        self.epoch_at(height)
            .block_signers
            .iter()
            .cloned()
            .collect()
    }

    pub fn verifier_at(&self, height: u64) -> RegistryVerifier {
        RegistryVerifier::new(std::sync::Arc::new(
            self.anchors_at(height).validators.clone(),
        ))
    }

    fn scheduled_at(&self, height: u64) -> &(Epoch, TrustAnchors) {
        self.epochs
            .iter()
            .rev()
            .find(|(epoch, _)| epoch.activation_height <= height)
            .unwrap_or(&self.epochs[0])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::MemoryStore;

    fn genesis() -> Epoch {
        Epoch {
            activation_height: 0,
            validator_ids: vec!["v0".into(), "v1".into()],
            vote_keys: BTreeMap::from([("v0".into(), "aa".into()), ("v1".into(), "bb".into())]),
            attester_keys: BTreeMap::from([("v0".into(), "cc".into()), ("v1".into(), "dd".into())]),
            block_signers: BTreeSet::from(["aa".into(), "bb".into()]),
        }
    }

    #[test]
    fn every_height_resolves_to_epoch_zero() {
        let schedule = EpochSchedule::starting_with(genesis()).unwrap();
        for height in [0, 1, 182, u64::MAX] {
            assert_eq!(schedule.epoch_at(height), &genesis());
            assert_eq!(
                schedule.anchors_at(height).validators.get("v1"),
                Some(&[0xbb][..])
            );
            assert_eq!(schedule.block_signers_at(height), vec!["aa", "bb"]);
        }
    }

    #[test]
    fn first_start_pins_epoch_zero_and_restarts_must_match_it() {
        let store = MemoryStore::new();
        EpochSchedule::pinned_in(&store, genesis()).unwrap();
        assert_eq!(store.read_genesis_epoch().unwrap(), Some(genesis()));
        EpochSchedule::pinned_in(&store, genesis()).unwrap();

        let mut reordered = genesis();
        reordered.validator_ids.reverse();
        let mut rekeyed = genesis();
        rekeyed.attester_keys.insert("v1".into(), "ee".into());
        for (drifted, field) in [(reordered, "validator order"), (rekeyed, "attester keys")] {
            let refusal = EpochSchedule::pinned_in(&store, drifted).err().unwrap();
            assert!(refusal.ends_with(field), "{refusal}");
        }
        assert_eq!(store.read_genesis_epoch().unwrap(), Some(genesis()));
    }
}
