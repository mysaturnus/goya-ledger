use super::*;
use crate::consensus::bft::types::VoteMessage;

#[derive(Clone)]
struct AcceptAllIn(u64);

impl SignatureVerifier for AcceptAllIn {
    fn verify(&self, _voter_id: &str, _payload: &[u8], signature: &[u8]) -> bool {
        !signature.is_empty()
    }

    fn epoch(&self) -> u64 {
        self.0
    }
}

fn ids(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| name.to_string()).collect()
}

fn prepare_qc(epoch: u64, round: u64, voters: &[&str]) -> QuorumCertificate {
    let votes = voters
        .iter()
        .map(|voter| VoteMessage {
            block_hash: [9u8; 32],
            round,
            phase: BftPhase::Prepare,
            voter_id: voter.to_string(),
            signature: vec![1u8; 64],
        })
        .collect();
    QuorumCertificate::new(BftPhase::Prepare, [9u8; 32], round, votes)
        .unwrap()
        .in_epoch(epoch)
}

fn timeout(round: u64, voter: &str) -> TimeoutVote {
    TimeoutVote {
        round,
        voter_id: voter.into(),
        signature: vec![1u8; 64],
    }
}

#[test]
fn entering_an_epoch_swaps_the_set_keeps_the_round_and_honours_the_retiring_certificate() {
    let mut manager = RoundManager::new(
        "v0".into(),
        ids(&["v0", "v1", "v2", "v3"]),
        AcceptAllIn(0),
        RoundManagerConfig::default(),
    );
    manager.start();
    manager.jump_to_round(5);
    manager.process_timeout_vote(&timeout(5, "v3"));
    assert_eq!(manager.leader_for_round(7), "v3");

    manager.enter_epoch(ids(&["v0", "v1", "v2", "v4"]), AcceptAllIn(1));

    assert_eq!(manager.epoch(), 1);
    assert_eq!(manager.current_round(), 5);
    assert_eq!(manager.leader_for_round(7), "v4");
    assert!(manager.timeouts.is_empty());
    assert!(manager.process_timeout_vote(&timeout(6, "v3")).is_none());
    assert!(!manager.enter_justified_round(6, Some(&prepare_qc(2, 5, &["v0", "v1", "v2"]))));
    assert!(manager.enter_justified_round(6, Some(&prepare_qc(0, 5, &["v1", "v2", "v3"]))));
    assert!(manager.enter_justified_round(7, Some(&prepare_qc(1, 6, &["v0", "v1", "v4"]))));
    assert!(!manager.enter_justified_round(8, Some(&prepare_qc(1, 7, &["v1", "v2", "v3"]))));
    assert!(!manager.enter_justified_round(8, Some(&prepare_qc(0, 7, &["v0", "v1", "v4"]))));
}
