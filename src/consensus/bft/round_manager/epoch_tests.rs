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

#[derive(Clone)]
struct SignatureIsPayloadIn(u64);

impl SignatureVerifier for SignatureIsPayloadIn {
    fn verify(&self, _voter_id: &str, payload: &[u8], signature: &[u8]) -> bool {
        payload == signature
    }

    fn epoch(&self) -> u64 {
        self.0
    }
}

#[test]
fn votes_and_timeouts_signed_in_another_epoch_or_by_a_retired_voter_are_rejected() {
    let mut manager = RoundManager::new(
        "v0".into(),
        ids(&["v0", "v1", "v2", "v4"]),
        SignatureIsPayloadIn(1),
        RoundManagerConfig::default(),
    );
    manager.start();
    let vote_signed_in = |epoch: u64, voter: &str| {
        let mut vote = VoteMessage {
            block_hash: [9u8; 32],
            round: 3,
            phase: BftPhase::Prepare,
            voter_id: voter.into(),
            signature: vec![],
        };
        vote.signature = vote.payload_in(epoch);
        vote
    };
    let timeout_signed_in = |epoch: u64, voter: &str| TimeoutVote {
        round: 3,
        voter_id: voter.into(),
        signature: timeout_signing_payload(epoch, 3, voter),
    };

    assert!(manager.validate_vote(&vote_signed_in(1, "v1")).is_ok());
    assert!(matches!(
        manager.validate_vote(&vote_signed_in(0, "v1")),
        Err(QcError::InvalidSignature(_))
    ));
    assert!(matches!(
        manager.validate_vote(&vote_signed_in(1, "v3")),
        Err(QcError::UnknownVoter(_))
    ));
    assert!(manager
        .validate_timeout(&timeout_signed_in(1, "v1"))
        .is_ok());
    for forged in [timeout_signed_in(0, "v2"), timeout_signed_in(1, "v3")] {
        assert!(manager.process_timeout_vote(&forged).is_none());
        assert!(!manager.timeouts.contains_key(&forged.voter_id));
    }
}
