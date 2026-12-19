use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock};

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
    fn trust_anchors(&self, number: u64) -> Result<TrustAnchors, String> {
        let vote_keys = self
            .vote_keys
            .iter()
            .map(|(id, key)| {
                hex::decode(key)
                    .map(|bytes| (id.clone(), bytes))
                    .map_err(|e| format!("vote key of {id} in epoch {number} is not hex: {e}"))
            })
            .collect::<Result<_, _>>()?;
        Ok(TrustAnchors {
            epoch: number,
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

#[derive(Clone)]
struct ScheduledEpoch {
    number: u64,
    epoch: Epoch,
    anchors: TrustAnchors,
}

impl ScheduledEpoch {
    fn verifier(&self) -> RegistryVerifier {
        RegistryVerifier::new(Arc::new(self.anchors.validators.clone())).in_epoch(self.number)
    }

    fn new(number: u64, epoch: Epoch) -> Result<Self, String> {
        let anchors = epoch.trust_anchors(number)?;
        Ok(Self {
            number,
            epoch,
            anchors,
        })
    }
}

pub struct EpochSchedule {
    store: Arc<dyn BlockStore>,
    epochs: RwLock<Vec<ScheduledEpoch>>,
}

impl EpochSchedule {
    pub fn pinned_in(store: Arc<dyn BlockStore>, configured: Epoch) -> Result<Self, String> {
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
        let schedule = Self {
            store,
            epochs: RwLock::new(vec![ScheduledEpoch::new(0, configured)?]),
        };
        schedule.read_recorded_epochs()?;
        Ok(schedule)
    }

    pub fn epoch_at(&self, height: u64) -> Epoch {
        self.scheduled_at(height).epoch
    }

    pub fn number_at(&self, height: u64) -> u64 {
        self.scheduled_at(height).number
    }

    pub fn anchors_at(&self, height: u64) -> TrustAnchors {
        self.scheduled_at(height).anchors
    }

    pub fn block_signers_at(&self, height: u64) -> Vec<String> {
        self.epoch_at(height).block_signers.into_iter().collect()
    }

    pub fn admitted_signers_at(&self, height: u64) -> Vec<String> {
        let in_force = self.number_at(height);
        self.refreshed()
            .iter()
            .filter(|scheduled| {
                scheduled.number == in_force || scheduled.epoch.activation_height > height
            })
            .flat_map(|scheduled| scheduled.epoch.block_signers.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    pub fn verifier_at(&self, height: u64) -> RegistryVerifier {
        self.scheduled_at(height).verifier()
    }

    pub fn numbered(&self, number: u64) -> Option<(Epoch, RegistryVerifier)> {
        self.refreshed()
            .iter()
            .find(|scheduled| scheduled.number == number)
            .map(|scheduled| (scheduled.epoch.clone(), scheduled.verifier()))
    }

    fn scheduled_at(&self, height: u64) -> ScheduledEpoch {
        let epochs = self.refreshed();
        in_force(&epochs, height, |scheduled| {
            scheduled.epoch.activation_height
        })
        .clone()
    }

    fn refreshed(&self) -> std::sync::RwLockReadGuard<'_, Vec<ScheduledEpoch>> {
        if let Err(reason) = self.read_recorded_epochs() {
            log::warn!("epoch schedule: {reason}; using the epochs read so far");
        }
        self.epochs.read().unwrap_or_else(|e| e.into_inner())
    }

    fn read_recorded_epochs(&self) -> Result<(), String> {
        let recorded = self
            .store
            .validator_epochs()
            .map_err(|e| format!("reading recorded validator epochs: {e}"))?;
        let mut epochs = self.epochs.write().unwrap_or_else(|e| e.into_inner());
        let known = epochs.last().map_or(0, |scheduled| scheduled.number);
        for (number, epoch) in recorded.into_iter().filter(|(number, _)| *number > known) {
            epochs.push(ScheduledEpoch::new(number, epoch)?);
        }
        Ok(())
    }
}

pub fn height_after(committed_tip: Option<u64>) -> u64 {
    committed_tip.map_or(0, |tip| tip + 1)
}

pub fn in_force<T>(epochs: &[T], height: u64, activation_height: impl Fn(&T) -> u64) -> &T {
    epochs
        .iter()
        .rev()
        .find(|epoch| activation_height(*epoch) <= height)
        .unwrap_or(&epochs[0])
}

pub fn next_epoch_to_enter(current: u64, in_force: u64) -> Option<u64> {
    (in_force > current).then(|| current + 1)
}

#[cfg(kani)]
mod proofs {
    use super::{height_after, in_force, next_epoch_to_enter};

    const EPOCHS: usize = 4;

    fn any_schedule() -> [u64; EPOCHS] {
        let activations: [u64; EPOCHS] = kani::any();
        kani::assume(activations[0] == 0);
        kani::assume(activations.windows(2).all(|pair| pair[0] < pair[1]));
        activations
    }

    fn any_committed_tip() -> Option<u64> {
        let tip: Option<u64> = kani::any();
        kani::assume(tip != Some(u64::MAX));
        tip
    }

    fn due_epoch(activations: &[u64; EPOCHS], next_height: u64) -> usize {
        let numbered: [(usize, u64); EPOCHS] =
            std::array::from_fn(|number| (number, activations[number]));
        in_force(&numbered, next_height, |epoch| epoch.1).0
    }

    fn committed(tip: Option<u64>, height: u64) -> bool {
        tip.is_some_and(|tip| tip >= height)
    }

    fn any_entered_epoch(due: usize) -> usize {
        let entered: usize = kani::any();
        kani::assume((1..=due).contains(&entered));
        entered
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn entering_an_epoch_needs_the_block_before_its_activation() {
        let activations = any_schedule();
        let tip = any_committed_tip();
        let entered = any_entered_epoch(due_epoch(&activations, height_after(tip)));
        assert!(committed(tip, activations[entered] - 1));
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn an_epoch_is_entered_once_the_block_before_it_is_committed() {
        let activations = any_schedule();
        let tip = any_committed_tip();
        let number: usize = kani::any();
        kani::assume(number < EPOCHS);
        if committed(tip, activations[number].saturating_sub(1)) && tip.is_some() {
            assert!(due_epoch(&activations, height_after(tip)) >= number);
        }
    }

    fn run_the_entry_loop(
        start: u64,
        in_force: u64,
        next: impl Fn(u64, u64) -> Option<u64>,
        on_entry: impl Fn(u64, u64),
    ) -> u64 {
        let mut current = start;
        for _ in 0..EPOCHS {
            let Some(number) = next(current, in_force) else {
                break;
            };
            on_entry(current, number);
            current = number;
        }
        current
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn the_entry_loop_steps_one_epoch_at_a_time_up_to_the_one_in_force() {
        let activations = any_schedule();
        let tip = any_committed_tip();
        let in_force = due_epoch(&activations, height_after(tip)) as u64;
        let start: u64 = kani::any();
        kani::assume(start < EPOCHS as u64);
        let reached =
            run_the_entry_loop(start, in_force, next_epoch_to_enter, |current, number| {
                assert_eq!(number, current + 1);
                assert!(number <= in_force);
                assert!(committed(tip, activations[number as usize] - 1));
            });
        assert_eq!(reached, start.max(in_force));
    }

    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::should_panic]
    fn an_entry_loop_without_the_check_enters_too_early() {
        let activations = any_schedule();
        let tip = any_committed_tip();
        let in_force = due_epoch(&activations, height_after(tip)) as u64;
        let last = EPOCHS as u64 - 1;
        let unchecked = |current: u64, _in_force: u64| (current < last).then(|| current + 1);
        run_the_entry_loop(0, in_force, unchecked, |_, number| {
            assert!(committed(tip, activations[number as usize] - 1));
        });
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn a_height_is_decidable_only_inside_its_epoch() {
        let activations = any_schedule();
        let height: u64 = kani::any();
        let epoch = due_epoch(&activations, height);
        assert!(activations[epoch] <= height);
        if epoch + 1 < EPOCHS {
            assert!(height < activations[epoch + 1]);
        }
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn a_vote_in_an_epoch_needs_the_block_before_its_activation() {
        let activations = any_schedule();
        let tip = any_committed_tip();
        let in_force = due_epoch(&activations, height_after(tip)) as u64;
        let epoch = run_the_entry_loop(0, in_force, next_epoch_to_enter, |_, _| {}) as usize;
        let height: u64 = kani::any();
        kani::assume(due_epoch(&activations, height) == epoch);
        assert!(activations[epoch] <= height);
        if epoch > 0 {
            assert!(committed(tip, activations[epoch] - 1));
        }
    }

    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::should_panic]
    fn entering_every_recorded_epoch_breaks_the_boundary() {
        let activations = any_schedule();
        let tip = any_committed_tip();
        let entered = any_entered_epoch(EPOCHS - 1);
        assert!(committed(tip, activations[entered] - 1));
    }

    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::should_panic]
    fn entering_one_block_early_breaks_the_boundary() {
        let activations = any_schedule();
        let tip = any_committed_tip();
        kani::assume(tip.is_some_and(|tip| tip < u64::MAX - 1));
        let entered = any_entered_epoch(due_epoch(&activations, height_after(tip) + 1));
        assert!(committed(tip, activations[entered] - 1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::bft::quorum::SignatureVerifier;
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

    fn replacing_v1_at(activation_height: u64) -> Epoch {
        Epoch {
            activation_height,
            vote_keys: BTreeMap::from([("v0".into(), "aa".into()), ("v1".into(), "ee".into())]),
            attester_keys: BTreeMap::from([("v0".into(), "cc".into()), ("v1".into(), "ff".into())]),
            block_signers: BTreeSet::from(["aa".into(), "ee".into()]),
            ..genesis()
        }
    }

    fn store() -> Arc<dyn BlockStore> {
        Arc::new(MemoryStore::new())
    }

    #[test]
    fn every_height_resolves_to_epoch_zero() {
        let schedule = EpochSchedule::pinned_in(store(), genesis()).unwrap();
        for height in [0, 1, 182, u64::MAX] {
            assert_eq!(schedule.epoch_at(height), genesis());
            assert_eq!(schedule.number_at(height), 0);
            assert_eq!(
                schedule.anchors_at(height).validators.get("v1"),
                Some(&[0xbb][..])
            );
            assert_eq!(schedule.block_signers_at(height), vec!["aa", "bb"]);
            assert_eq!(schedule.admitted_signers_at(height), vec!["aa", "bb"]);
        }
    }

    #[test]
    fn first_start_pins_epoch_zero_and_restarts_must_match_it() {
        let store = store();
        EpochSchedule::pinned_in(store.clone(), genesis()).unwrap();
        assert_eq!(store.read_genesis_epoch().unwrap(), Some(genesis()));
        EpochSchedule::pinned_in(store.clone(), genesis()).unwrap();

        let mut reordered = genesis();
        reordered.validator_ids.reverse();
        let mut rekeyed = genesis();
        rekeyed.attester_keys.insert("v1".into(), "ee".into());
        for (drifted, field) in [(reordered, "validator order"), (rekeyed, "attester keys")] {
            let refusal = EpochSchedule::pinned_in(store.clone(), drifted)
                .err()
                .unwrap();
            assert!(refusal.ends_with(field), "{refusal}");
        }
        assert_eq!(store.read_genesis_epoch().unwrap(), Some(genesis()));
    }

    #[test]
    fn an_epoch_recorded_on_chain_takes_over_at_its_activation_height() {
        let store = store();
        let schedule = EpochSchedule::pinned_in(store.clone(), genesis()).unwrap();
        store
            .write_validator_epoch(1, &replacing_v1_at(10))
            .unwrap();

        assert_eq!(schedule.number_at(9), 0);
        assert_eq!(schedule.verifier_at(9).epoch(), 0);
        assert_eq!(schedule.number_at(10), 1);
        assert_eq!(schedule.epoch_at(10), replacing_v1_at(10));
        assert_eq!(schedule.anchors_at(10).epoch, 1);
        assert_eq!(schedule.verifier_at(10).epoch(), 1);
        assert_eq!(schedule.anchors_at(10).commit_quorum().epoch(), 1);
        assert_eq!(schedule.block_signers_at(10), vec!["aa", "ee"]);
    }

    #[test]
    fn a_pending_joiner_is_admitted_as_a_peer_before_its_activation() {
        let store = store();
        store
            .write_validator_epoch(1, &replacing_v1_at(10))
            .unwrap();
        let schedule = EpochSchedule::pinned_in(store, genesis()).unwrap();

        assert_eq!(schedule.admitted_signers_at(9), vec!["aa", "bb", "ee"]);
        assert_eq!(schedule.admitted_signers_at(10), vec!["aa", "ee"]);
    }
}
