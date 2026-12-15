use super::*;
use crate::identity::signing::{MlDsaSigningProvider, SigningProvider, SlhDsaSigningProvider};
use crate::storage::MemoryStore;
use std::sync::OnceLock;

struct Keys {
    id: String,
    vote: MlDsaSigningProvider,
    attestation: SlhDsaSigningProvider,
}

fn validator(id: &str) -> Keys {
    Keys {
        id: id.to_string(),
        vote: MlDsaSigningProvider::generate(),
        attestation: SlhDsaSigningProvider::generate(),
    }
}

fn keys() -> &'static (Vec<Keys>, Keys) {
    static KEYS: OnceLock<(Vec<Keys>, Keys)> = OnceLock::new();
    KEYS.get_or_init(|| {
        let members = ["v0", "v1", "v2", "v3"].map(validator).into();
        (members, validator("v3"))
    })
}

fn genesis_epoch() -> Epoch {
    let members = &keys().0;
    Epoch {
        activation_height: 0,
        validator_ids: members.iter().map(|k| k.id.clone()).collect(),
        vote_keys: members
            .iter()
            .map(|k| (k.id.clone(), hex::encode(k.vote.public_key())))
            .collect(),
        attester_keys: members
            .iter()
            .map(|k| (k.id.clone(), hex::encode(k.attestation.public_key())))
            .collect(),
        block_signers: members
            .iter()
            .map(|k| hex::encode(k.vote.public_key()))
            .collect(),
    }
}

fn genesis_block(timestamp: u64) -> Block {
    Block {
        timestamp,
        ..crate::channel::genesis::create_genesis_block(
            "default",
            &crate::channel::config::ChannelConfig::default(),
        )
    }
}

fn store_with(genesis: Block) -> MemoryStore {
    let store = MemoryStore::new();
    store.write_block(&genesis).unwrap();
    store.write_genesis_epoch(&genesis_epoch()).unwrap();
    store
}

fn lab_store() -> MemoryStore {
    store_with(genesis_block(1_700_000_000))
}

fn replacing_v3(store: &dyn BlockStore, activation_height: u64) -> ValidatorSetChange {
    let newcomer = &keys().1;
    ValidatorSetChange {
        chain_id: chain_id(store).unwrap(),
        epoch: 1,
        activation_height,
        removed: vec!["v3".into()],
        added: vec![JoiningValidator {
            id: newcomer.id.clone(),
            vote_key: hex::encode(newcomer.vote.public_key()),
            attestation_key: hex::encode(newcomer.attestation.public_key()),
        }],
    }
}

fn signed_by(change: ValidatorSetChange, signers: &[usize]) -> SignedValidatorSetChange {
    let quorum_message = change.signed_bytes(QUORUM_DOMAIN);
    let possession_message = change.signed_bytes(POSSESSION_DOMAIN);
    let newcomer = &keys().1;
    SignedValidatorSetChange {
        quorum_signatures: signers
            .iter()
            .map(|&i| {
                let signer = &keys().0[i];
                (
                    signer.id.clone(),
                    hex::encode(signer.vote.sign(&quorum_message).unwrap()),
                )
            })
            .collect(),
        possession_proofs: BTreeMap::from([(
            newcomer.id.clone(),
            PossessionProof {
                vote_signature: hex::encode(newcomer.vote.sign(&possession_message).unwrap()),
                attestation_signature: hex::encode(
                    newcomer.attestation.sign(&possession_message).unwrap(),
                ),
            },
        )]),
        change,
    }
}

fn change_transaction(signed: SignedValidatorSetChange) -> Transaction {
    Transaction {
        id: "valset-1".into(),
        block_height: 0,
        timestamp: 1_700_000_100,
        input_did: "validator-set".into(),
        output_recipient: "validator-set".into(),
        amount: 0,
        state: "pending".into(),
        fee: 0,
        payload: Some(TxPayload::ChangeValidatorSet(signed)),
    }
}

#[test]
fn a_quorum_signed_replacement_records_the_pending_epoch_in_place() {
    let store = lab_store();
    let signed = signed_by(replacing_v3(&store, 8), &[0, 1, 2]);
    apply_change(&store, &signed, 5).unwrap();

    let recorded = store.validator_epochs().unwrap();
    assert_eq!(recorded.len(), 1);
    let (number, epoch) = &recorded[0];
    let newcomer_vote = hex::encode(keys().1.vote.public_key());
    assert_eq!(*number, 1);
    assert_eq!(epoch.activation_height, 8);
    assert_eq!(epoch.validator_ids, vec!["v0", "v1", "v2", "v3"]);
    assert_eq!(epoch.vote_keys["v3"], newcomer_vote);
    assert_eq!(epoch.vote_keys["v0"], genesis_epoch().vote_keys["v0"]);
    assert!(epoch.block_signers.contains(&newcomer_vote));
    assert_eq!(epoch.block_signers.len(), 4);
}

#[test]
fn invalid_changes_record_nothing() {
    let store = lab_store();
    let valid = signed_by(replacing_v3(&store, 8), &[0, 1, 2]);

    let mut foreign_possession = valid.clone();
    foreign_possession
        .possession_proofs
        .get_mut("v3")
        .unwrap()
        .attestation_signature = hex::encode(
        keys().0[0]
            .attestation
            .sign(&valid.change.signed_bytes(POSSESSION_DOMAIN))
            .unwrap(),
    );
    let mut impostor = valid.clone();
    let signature = impostor.quorum_signatures.remove("v2").unwrap();
    impostor.quorum_signatures.insert("v3".into(), signature);
    let mut outsider = valid.clone();
    outsider
        .quorum_signatures
        .insert("v9".into(), valid.quorum_signatures["v0"].clone());
    let mut wrong_domain = valid.clone();
    wrong_domain.quorum_signatures.insert(
        "v0".into(),
        hex::encode(
            keys().0[0]
                .vote
                .sign(&valid.change.signed_bytes(POSSESSION_DOMAIN))
                .unwrap(),
        ),
    );
    let mut other_chain = replacing_v3(&store, 8);
    other_chain.chain_id = "ff".repeat(32);
    let too_few = signed_by(replacing_v3(&store, 8), &[0, 1]);
    let too_soon = signed_by(replacing_v3(&store, 6), &[0, 1, 2]);

    let cases = [
        (foreign_possession, "does not prove possession"),
        (impostor, "does not verify"),
        (outsider, "is not a validator"),
        (wrong_domain, "does not verify"),
        (signed_by(other_chain, &[0, 1, 2]), "signed for chain"),
        (too_few, "3 required"),
        (too_soon, "outside"),
    ];
    for (signed, reason) in cases {
        let refusal = apply_change(&store, &signed, 5).unwrap_err();
        assert!(refusal.contains(reason), "{refusal}");
    }
    assert!(store.validator_epochs().unwrap().is_empty());
}

#[test]
fn a_second_change_waits_for_the_pending_one() {
    let store = lab_store();
    apply_change(&store, &signed_by(replacing_v3(&store, 8), &[0, 1, 2]), 5).unwrap();
    let mut next = replacing_v3(&store, 10);
    next.epoch = 2;
    let refusal = apply_change(&store, &signed_by(next, &[0, 1, 2]), 6).unwrap_err();
    assert!(refusal.contains("still pending"), "{refusal}");
}

#[test]
fn mainnet_genesis_switches_changes_off() {
    let mainnet = genesis_block(crate::channel::genesis::network_genesis_timestamp(
        "mainnet",
    ));
    let store = store_with(mainnet);
    let chain = chain_id(&store).unwrap();
    assert_eq!(
        chain,
        crate::storage::chain_state::MAINNET_STATE_CHECKPOINTS[0].genesis_hash
    );
    assert!(!changes_enabled_on(&chain));
    let signed = signed_by(replacing_v3(&store, 8), &[0, 1, 2]);
    assert!(refuse_switched_off(&store, &[change_transaction(signed.clone())]).is_err());
    assert!(apply_change(&store, &signed, 5).is_err());
    assert!(refuse_switched_off(&lab_store(), &[change_transaction(signed)]).is_ok());
}

#[test]
fn a_block_with_an_invalid_change_commits_and_marks_it_invalid() {
    let store = lab_store();
    let signed = signed_by(replacing_v3(&store, 8), &[0, 1]);
    let genesis = store.read_block(0).unwrap();
    let transactions = vec![change_transaction(signed)];
    let block = Block {
        height: 1,
        timestamp: 1_700_000_200,
        parent_hash: crate::mining::block_hash(&genesis),
        merkle_root: crate::mining::transactions_merkle_root(&transactions),
        transactions: transactions.iter().map(|tx| tx.id.clone()).collect(),
        transaction_data: transactions,
        ..genesis
    };
    crate::mining::persist_block(&store, &block).unwrap();
    assert_eq!(store.get_latest_height().unwrap(), 1);
    assert_eq!(
        store.read_transaction("valset-1").unwrap().state,
        crate::transaction::value::INVALID_PAYLOAD
    );
    assert!(store.validator_epochs().unwrap().is_empty());
}
