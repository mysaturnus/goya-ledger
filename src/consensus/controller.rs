//! BFT controller — bridges the RoundManager state machine with the P2P
//! network and block storage. Mines blocks when this node is leader.

use std::collections::HashMap;
use std::sync::Arc;

use tokio::sync::mpsc;

use crate::consensus::attestation::BlockAttestor;
use crate::consensus::bft::quorum::SignatureVerifier;
use crate::consensus::bft::round::{RoundAction, RoundEvent};
use crate::consensus::bft::round_manager::{ManagerAction, RoundManager, RoundManagerConfig};
use crate::consensus::bft::safety::ChainAncestryChecker;
use crate::consensus::bft::types::{
    proposal_signing_payload, timeout_signing_payload, QuorumCertificate, TimeoutMessage,
    TimeoutVote, VoteMessage,
};
use crate::consensus::bft::validator_registry::RegistryVerifier;
use crate::consensus::epochs::EpochSchedule;
use crate::consensus::receipt::verify_commit_qc;
use crate::identity::signing::SigningProvider;
use crate::mining::MiningService;
use crate::network::Node;
use crate::storage::traits::{Block, BlockAttestation, Transaction};
use crate::storage::BlockStore;
use crate::transaction::mempool::TransactionPool;

/// Events fed into the BFT controller from the network layer.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum BftEvent {
    /// A BFT proposal arrived from a peer.
    Proposal {
        round: u64,
        block_hash: [u8; 32],
        leader_id: String,
        block: Block,
        /// QC justifying this proposal (leader's high_qc).
        justify_qc: Option<crate::consensus::bft::types::QuorumCertificate>,
        leader_signature: Vec<u8>,
    },
    /// A BFT vote arrived from a peer.
    Vote(VoteMessage),
    Timeout(TimeoutMessage),
    Transaction(Transaction),
    Attestation(BlockAttestation),
    BlocksAdmitted(Vec<BlockAttestation>),
}

const EARLY_PROPOSAL_WINDOW: u64 = 2;

fn take_ready_proposal(
    early_proposals: &mut std::collections::BTreeMap<u64, BftEvent>,
    current_round: u64,
) -> Option<BftEvent> {
    *early_proposals = early_proposals.split_off(&current_round);
    early_proposals.remove(&current_round)
}

fn is_authentic_proposal(
    verifier: &impl SignatureVerifier,
    round_leader: &str,
    round: u64,
    block_hash: &[u8; 32],
    leader_id: &str,
    leader_signature: &[u8],
) -> bool {
    leader_id == round_leader
        && verifier.verify(
            leader_id,
            &proposal_signing_payload(verifier.epoch(), block_hash, round, leader_id),
            leader_signature,
        )
}

/// Run the BFT consensus loop. Mines when leader, votes when follower.
#[allow(clippy::too_many_arguments)]
pub async fn run_bft_loop(
    node_id: String,
    schedule: Arc<EpochSchedule>,
    mut rx: mpsc::Receiver<BftEvent>,
    node: Arc<Node>,
    store: Arc<dyn crate::storage::BlockStore>,
    signer: Arc<dyn SigningProvider>,
    mining_service: Arc<MiningService>,
    tx_pool: Arc<std::sync::Mutex<TransactionPool>>,
    wake: Arc<tokio::sync::Notify>,
    attestor: Option<Arc<BlockAttestor>>,
) {
    let config = RoundManagerConfig::default();
    if let Some(attestor) = attestor.clone() {
        seal_at_startup(attestor, node.clone());
    }
    let mut book = ProposalBook::new(store.clone(), schedule.clone());
    let mut manager = RoundManager::with_ancestry(
        node_id.clone(),
        schedule.epoch_at(0).validator_ids,
        schedule.verifier_at(0),
        config,
        Box::new(book.ancestry.clone()),
    );
    enter_due_epochs(&mut manager, &book, &node_id, signer.as_ref());
    log::info!(
        "BFT: running epoch {}; this node {}",
        manager.epoch(),
        membership(&manager, &node_id, signer.as_ref())
    );
    let mut pending_block: Option<Block> = None;
    // Buffer votes that arrive before the proposal for the current round.
    let mut early_votes: Vec<VoteMessage> = Vec::new();
    let mut early_proposals: std::collections::BTreeMap<u64, BftEvent> =
        std::collections::BTreeMap::new();

    let action = manager.start();
    handle_action(&action, &node, &signer, &node_id, &mut manager).await;

    // If we're leader of round 0, try to mine immediately.
    if manager.is_current_leader() {
        try_mine_and_propose(
            &mut manager,
            &mut pending_block,
            &node_id,
            &node,
            &signer,
            &mining_service,
            &tx_pool,
            &mut book,
        )
        .await;
    }

    let timeout_ms = manager.current_timeout_ms();
    #[allow(unused_mut)]
    let mut timeout = tokio::time::sleep(tokio::time::Duration::from_millis(timeout_ms));
    tokio::pin!(timeout);

    loop {
        let event = match take_ready_proposal(&mut early_proposals, manager.current_round()) {
            Some(held) => held,
            None => tokio::select! {
                Some(event) = rx.recv() => event,
                _ = wake.notified() => {
                    if manager.is_current_leader() && pending_block.is_none() {
                        try_mine_and_propose(&mut manager, &mut pending_block, &node_id, &node, &signer, &mining_service, &tx_pool, &mut book).await;
                    }
                    continue;
                }
                _ = &mut timeout => {
                    if enter_due_epochs(&mut manager, &book, &node_id, signer.as_ref()) {
                        pending_block = None;
                        early_votes.clear();
                    }
                    if !is_voting_member(&manager, &node_id, signer.as_ref()) {
                        reset_timeout(&mut timeout, &manager);
                        continue;
                    }
                    let round = manager.current_round();
                    let vote = TimeoutVote {
                        round,
                        voter_id: node_id.clone(),
                        signature: signer.sign(&timeout_signing_payload(manager.epoch(), round, &node_id)).unwrap_or_default(),
                    };
                    let message = manager.timeout_message(vote);
                    node.broadcast_message(&crate::network::Message::BftTimeout(message.clone())).await;
                    manager.record_local_timeout();
                    if let Some(attestor) = attestor.clone() {
                        tokio::task::spawn_blocking(move || attestor.accept_awaiting_blocks());
                    }
                    if manager.process_timeout_message(&message) {
                        enter_round_after_timeout(&mut manager, &mut pending_block, &mut early_votes, &mut timeout, &node_id, &node, &signer, &mining_service, &tx_pool, &mut book).await;
                    } else {
                        reset_timeout(&mut timeout, &manager);
                    }
                    continue;
                }
            },
        };
        match event {
            BftEvent::Proposal {
                round,
                block_hash,
                leader_id,
                block,
                justify_qc,
                leader_signature,
            } => {
                if round < manager.current_round() {
                    continue;
                }
                if enter_due_epochs(&mut manager, &book, &node_id, signer.as_ref()) {
                    pending_block = None;
                    early_votes.clear();
                }
                if !is_voting_member(&manager, &node_id, signer.as_ref()) {
                    continue;
                }
                if !book.is_decidable(block.height, manager.epoch()) {
                    log::warn!("BFT: rejected proposal from {leader_id} in round {round}: block {} lies outside epoch {}", block.height, manager.epoch());
                    continue;
                }
                if !is_authentic_proposal(
                    manager.verifier(),
                    manager.leader_for_round(round),
                    round,
                    &block_hash,
                    &leader_id,
                    &leader_signature,
                ) {
                    log::warn!("BFT: rejected proposal from {leader_id} in round {round}: not signed by the round's leader {}", manager.leader_for_round(round));
                    continue;
                }
                if !manager.enter_justified_round(round, justify_qc.as_ref()) {
                    if round <= manager.current_round() + EARLY_PROPOSAL_WINDOW {
                        log::info!("BFT: holding proposal from {leader_id} for round {round} until this node leaves round {}", manager.current_round());
                        early_proposals.insert(
                            round,
                            BftEvent::Proposal {
                                round,
                                block_hash,
                                leader_id,
                                block,
                                justify_qc,
                                leader_signature,
                            },
                        );
                    } else {
                        log::warn!("BFT: rejected proposal from {leader_id} in round {round}: no QC or timeout quorum justifies leaving round {}", manager.current_round());
                    }
                    continue;
                }
                if crate::mining::block_hash(&block) != block_hash {
                    log::warn!("BFT: rejected proposal from {leader_id} in round {round}: block body does not hash to {}", hex::encode(block_hash));
                    continue;
                }
                book.record(&block);
                reset_timeout(&mut timeout, &manager);
                pending_block = Some(block);
                let action = manager.process_event(RoundEvent::Proposal {
                    block_hash,
                    leader_id,
                    justify_qc,
                });
                let mut decided =
                    handle_action(&action, &node, &signer, &node_id, &mut manager).await;
                // Replay votes that arrived before this proposal.
                if !decided {
                    for buffered in early_votes.drain(..) {
                        let a = manager.process_event(RoundEvent::Vote(buffered));
                        if handle_action(&a, &node, &signer, &node_id, &mut manager).await {
                            decided = true;
                            break;
                        }
                    }
                }
                early_votes.clear();
                decided =
                    decided || replay_ready_votes(&node, &signer, &node_id, &mut manager).await;
                if decided {
                    if let Some(blk) = certified_block(
                        pending_block.take(),
                        manager.highest_commit_qc(),
                        &book.bodies,
                    ) {
                        commit_block(blk, &manager, &store, &node, &tx_pool, attestor.as_ref())
                            .await;
                    }
                    advance_round(
                        &mut manager,
                        &mut pending_block,
                        &mut timeout,
                        &node_id,
                        &node,
                        &signer,
                        &mining_service,
                        &tx_pool,
                        &mut book,
                    )
                    .await;
                } else {
                    reset_timeout(&mut timeout, &manager);
                }
            }
            BftEvent::Vote(vote) => {
                if !is_voting_member(&manager, &node_id, signer.as_ref()) {
                    continue;
                }
                if let Err(e) = manager.validate_vote(&vote) {
                    log::warn!(
                        "BFT: vote from {} for round {} ({:?}) rejected in epoch {}: {e}",
                        vote.voter_id,
                        vote.round,
                        vote.phase,
                        manager.epoch()
                    );
                }
                // Buffer votes that arrive before the proposal for this round.
                if vote.round == manager.current_round() && pending_block.is_none() {
                    log::debug!(
                        "BFT: buffering early vote from {} phase={:?} round={}",
                        vote.voter_id,
                        vote.phase,
                        vote.round
                    );
                    early_votes.push(vote);
                    continue;
                }
                let action = manager.process_event(RoundEvent::Vote(vote));
                let decided = handle_action(&action, &node, &signer, &node_id, &mut manager).await
                    || replay_ready_votes(&node, &signer, &node_id, &mut manager).await;
                if decided {
                    if let Some(blk) = certified_block(
                        pending_block.take(),
                        manager.highest_commit_qc(),
                        &book.bodies,
                    ) {
                        commit_block(blk, &manager, &store, &node, &tx_pool, attestor.as_ref())
                            .await;
                    }
                    advance_round(
                        &mut manager,
                        &mut pending_block,
                        &mut timeout,
                        &node_id,
                        &node,
                        &signer,
                        &mining_service,
                        &tx_pool,
                        &mut book,
                    )
                    .await;
                } else {
                    reset_timeout(&mut timeout, &manager);
                }
            }
            BftEvent::Timeout(message) => {
                if enter_due_epochs(&mut manager, &book, &node_id, signer.as_ref()) {
                    pending_block = None;
                    early_votes.clear();
                }
                if !is_voting_member(&manager, &node_id, signer.as_ref()) {
                    continue;
                }
                let sender_is_behind = manager.is_behind(&message);
                if manager.process_timeout_message(&message) {
                    enter_round_after_timeout(
                        &mut manager,
                        &mut pending_block,
                        &mut early_votes,
                        &mut timeout,
                        &node_id,
                        &node,
                        &signer,
                        &mining_service,
                        &tx_pool,
                        &mut book,
                    )
                    .await;
                } else if sender_is_behind {
                    if let Some(help) = manager.catch_up_message() {
                        node.broadcast_message(&crate::network::Message::BftTimeout(help))
                            .await;
                    }
                }
            }
            BftEvent::Attestation(attestation) => {
                if let Some(attestor) = attestor.clone() {
                    tokio::task::spawn_blocking(move || {
                        if let Err(reason) = attestor.accept(&attestation) {
                            log::warn!("BFT: attestation dropped: {reason}");
                        }
                    });
                }
            }
            BftEvent::BlocksAdmitted(received) => {
                if let Some(attestor) = attestor.clone() {
                    seal_missing(attestor, node.clone(), received);
                }
                if enter_due_epochs(&mut manager, &book, &node_id, signer.as_ref()) {
                    pending_block = None;
                    early_votes.clear();
                    reset_timeout(&mut timeout, &manager);
                }
            }
            BftEvent::Transaction(tx) => {
                let id = tx.id.clone();
                if let Err(reason) = crate::consensus::set_change::refuse_switched_off(
                    store.as_ref(),
                    std::slice::from_ref(&tx),
                ) {
                    log::warn!("BFT: gossiped transaction {id} refused: {reason}");
                    continue;
                }
                if let Err(reason) = tx_pool.lock().unwrap_or_else(|e| e.into_inner()).add(tx) {
                    log::debug!("BFT: gossiped transaction {id} not queued: {reason}");
                    continue;
                }
                if manager.is_current_leader() && pending_block.is_none() {
                    try_mine_and_propose(
                        &mut manager,
                        &mut pending_block,
                        &node_id,
                        &node,
                        &signer,
                        &mining_service,
                        &tx_pool,
                        &mut book,
                    )
                    .await;
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn enter_round_after_timeout(
    manager: &mut RoundManager<RegistryVerifier>,
    pending_block: &mut Option<Block>,
    early_votes: &mut Vec<VoteMessage>,
    timeout: &mut std::pin::Pin<&mut tokio::time::Sleep>,
    node_id: &str,
    node: &Arc<Node>,
    signer: &Arc<dyn SigningProvider>,
    mining_service: &Arc<MiningService>,
    tx_pool: &Arc<std::sync::Mutex<TransactionPool>>,
    book: &mut ProposalBook,
) {
    early_votes.clear();
    *pending_block = None;
    reset_timeout(timeout, manager);
    let am_leader = manager.is_current_leader();
    log::info!(
        "BFT timeout: advanced to round {}, am_leader={am_leader}",
        manager.current_round()
    );
    if am_leader {
        try_mine_and_propose(
            manager,
            pending_block,
            node_id,
            node,
            signer,
            mining_service,
            tx_pool,
            book,
        )
        .await;
    }
}

struct ProposalBook {
    ancestry: Arc<ChainAncestryChecker>,
    bodies: HashMap<[u8; 32], Block>,
    store: Arc<dyn BlockStore>,
    schedule: Arc<EpochSchedule>,
}

impl ProposalBook {
    fn new(store: Arc<dyn BlockStore>, schedule: Arc<EpochSchedule>) -> Self {
        Self {
            ancestry: Arc::new(ChainAncestryChecker::new(store.clone())),
            bodies: HashMap::new(),
            store,
            schedule,
        }
    }

    fn is_decidable(&self, height: u64, epoch: u64) -> bool {
        self.schedule.number_at(height) == epoch
    }

    fn next_height(&self) -> u64 {
        crate::consensus::epochs::height_after(self.store.get_latest_height().ok())
    }

    fn record(&mut self, block: &Block) {
        self.ancestry.index_proposal(block);
        self.bodies
            .insert(crate::mining::block_hash(block), block.clone());
    }

    fn reproposal(&self, high_qc: Option<&QuorumCertificate>) -> Option<Block> {
        reproposable_block(high_qc, &self.bodies, self.store.as_ref())
    }

    fn forget_decided(&mut self) {
        let Ok(tip) = self.store.get_latest_height() else {
            return;
        };
        self.bodies.retain(|_, block| block.height > tip);
    }
}

fn is_voting_member(
    manager: &RoundManager<RegistryVerifier>,
    node_id: &str,
    signer: &dyn SigningProvider,
) -> bool {
    manager.verifier().key_of(node_id) == Some(signer.public_key().as_slice())
}

fn membership(
    manager: &RoundManager<RegistryVerifier>,
    node_id: &str,
    signer: &dyn SigningProvider,
) -> &'static str {
    if is_voting_member(manager, node_id, signer) {
        "votes in it"
    } else {
        "observes it: its key is not the epoch's key for its id"
    }
}

fn enter_due_epochs(
    manager: &mut RoundManager<RegistryVerifier>,
    book: &ProposalBook,
    node_id: &str,
    signer: &dyn SigningProvider,
) -> bool {
    let next_height = book.next_height();
    let mut entered = false;
    while let Some(number) = crate::consensus::epochs::next_epoch_to_enter(
        manager.epoch(),
        book.schedule.number_at(next_height),
    ) {
        let Some((epoch, verifier)) = book.schedule.numbered(number) else {
            log::error!("BFT: epoch {number} is due at height {next_height} but is not recorded");
            break;
        };
        manager.enter_epoch(epoch.validator_ids, verifier);
        log::info!(
            "BFT: entered epoch {number} at height {next_height} after committing block {}; this node {}",
            next_height - 1,
            membership(manager, node_id, signer)
        );
        entered = true;
    }
    entered
}

fn certified_block(
    pending: Option<Block>,
    commit_qc: Option<&QuorumCertificate>,
    bodies: &HashMap<[u8; 32], Block>,
) -> Option<Block> {
    let certified_hash = commit_qc?.block_hash;
    let block = pending
        .filter(|block| crate::mining::block_hash(block) == certified_hash)
        .or_else(|| bodies.get(&certified_hash).cloned());
    if block.is_none() {
        log::warn!(
            "BFT: decided block {} has no known body; state sync will fetch it",
            hex::encode(certified_hash)
        );
    }
    block
}

fn reproposable_block(
    high_qc: Option<&QuorumCertificate>,
    bodies: &HashMap<[u8; 32], Block>,
    store: &dyn BlockStore,
) -> Option<Block> {
    let block = bodies.get(&high_qc?.block_hash)?;
    let is_decided = store.block_exists(block.height).unwrap_or(true);
    let parent_is_tip =
        crate::mining::parent_hash_at(store, block.height).ok()? == block.parent_hash;
    (!is_decided && parent_is_tip).then(|| block.clone())
}

fn build_proposal(
    book: &ProposalBook,
    high_qc: Option<&QuorumCertificate>,
    mining_service: &MiningService,
    tx_pool: &std::sync::Mutex<TransactionPool>,
) -> Option<Block> {
    if let Some(block) = book.reproposal(high_qc) {
        log::info!("BFT leader re-proposes undecided block {}", block.height);
        return Some(block);
    }
    let txs = tx_pool
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .drain_for_block(crate::mining::MAX_BLOCK_TRANSACTIONS);
    if txs.is_empty() {
        return None;
    }
    let tx_count = txs.len();
    match mining_service.build_block("auto-miner", txs) {
        Ok(block) => {
            log::info!(
                "BFT leader built block {} with {tx_count} tx(s)",
                block.height
            );
            Some(block)
        }
        Err(e) => {
            log::error!("BFT leader could not build a block with {tx_count} tx(s): {e}");
            None
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn try_mine_and_propose(
    manager: &mut RoundManager<RegistryVerifier>,
    pending_block: &mut Option<Block>,
    node_id: &str,
    node: &Arc<Node>,
    signer: &Arc<dyn SigningProvider>,
    mining_service: &Arc<MiningService>,
    tx_pool: &Arc<std::sync::Mutex<TransactionPool>>,
    book: &mut ProposalBook,
) {
    if !is_voting_member(manager, node_id, signer.as_ref()) {
        return;
    }
    let next_height = book.next_height();
    if !book.is_decidable(next_height, manager.epoch()) {
        log::warn!(
            "BFT: not proposing block {next_height}: it lies outside epoch {}",
            manager.epoch()
        );
        return;
    }
    let Some(block) = build_proposal(book, manager.safety().high_qc(), mining_service, tx_pool)
    else {
        return;
    };
    let height = block.height;
    let block_hash = crate::mining::block_hash(&block);
    book.record(&block);
    *pending_block = Some(block.clone());

    let block_data = serde_json::to_vec(&block).unwrap_or_default();
    let justify_qc_data = manager
        .safety()
        .high_qc()
        .and_then(|qc| serde_json::to_vec(qc).ok())
        .unwrap_or_default();
    let leader_signature = signer
        .sign(&proposal_signing_payload(
            manager.epoch(),
            &block_hash,
            manager.current_round(),
            node_id,
        ))
        .unwrap_or_default();
    let msg = crate::network::Message::BftProposal {
        round: manager.current_round(),
        block_hash,
        leader_id: node_id.to_string(),
        block_data,
        justify_qc: justify_qc_data,
        leader_signature,
    };
    node.broadcast_message(&msg).await;

    let action = manager.process_event(RoundEvent::StartAsLeader { block_hash });
    handle_action(&action, node, signer, node_id, manager).await;
    log::info!(
        "BFT: proposed block {} at round {}",
        height,
        manager.current_round()
    );
}

#[allow(clippy::too_many_arguments)]
async fn advance_round(
    manager: &mut RoundManager<RegistryVerifier>,
    pending_block: &mut Option<Block>,
    timeout: &mut std::pin::Pin<&mut tokio::time::Sleep>,
    node_id: &str,
    node: &Arc<Node>,
    signer: &Arc<dyn SigningProvider>,
    mining_service: &Arc<MiningService>,
    tx_pool: &Arc<std::sync::Mutex<TransactionPool>>,
    book: &mut ProposalBook,
) {
    book.forget_decided();
    enter_due_epochs(manager, book, node_id, signer.as_ref());
    let adv = manager.advance_after_decide();
    handle_action(&adv, node, signer, node_id, manager).await;
    reset_timeout(timeout, manager);
    if manager.is_current_leader() {
        try_mine_and_propose(
            manager,
            pending_block,
            node_id,
            node,
            signer,
            mining_service,
            tx_pool,
            book,
        )
        .await;
    }
}

fn reset_timeout(
    timeout: &mut std::pin::Pin<&mut tokio::time::Sleep>,
    manager: &RoundManager<RegistryVerifier>,
) {
    let ms = manager.current_timeout_ms();
    timeout
        .as_mut()
        .reset(tokio::time::Instant::now() + tokio::time::Duration::from_millis(ms));
}

async fn replay_ready_votes(
    node: &Arc<Node>,
    signer: &Arc<dyn SigningProvider>,
    node_id: &str,
    manager: &mut RoundManager<RegistryVerifier>,
) -> bool {
    loop {
        let ready = manager.take_ready_votes();
        if ready.is_empty() {
            return false;
        }
        for vote in ready {
            let action = manager.process_event(RoundEvent::Vote(vote));
            if handle_action(&action, node, signer, node_id, manager).await {
                return true;
            }
        }
    }
}

async fn handle_action(
    action: &ManagerAction,
    node: &Arc<Node>,
    signer: &Arc<dyn SigningProvider>,
    node_id: &str,
    manager: &mut RoundManager<RegistryVerifier>,
) -> bool {
    match action {
        ManagerAction::Round(RoundAction::SendVote(vote)) => {
            let mut signed_vote = vote.clone();
            let payload = VoteMessage::signing_payload_in(
                manager.epoch(),
                vote.phase,
                &vote.block_hash,
                vote.round,
                &vote.voter_id,
            );
            signed_vote.signature = signer.sign(&payload).unwrap_or_default();
            // Count our own vote locally so we contribute to quorum.
            let self_action = manager.process_event(RoundEvent::Vote(signed_vote.clone()));
            let msg = crate::network::Message::BftVote(signed_vote);
            node.broadcast_message(&msg).await;
            matches!(
                self_action,
                ManagerAction::Round(RoundAction::Decide { .. })
            )
        }
        ManagerAction::Round(RoundAction::BroadcastProposal { block_hash }) => {
            log::info!(
                "BFT: broadcasting proposal hash={}",
                hex::encode(block_hash)
            );
            // Leader also votes Prepare (counts toward quorum).
            let mut vote = VoteMessage {
                block_hash: *block_hash,
                round: manager.current_round(),
                phase: crate::consensus::bft::types::BftPhase::Prepare,
                voter_id: node_id.to_string(),
                signature: Vec::new(),
            };
            let payload = VoteMessage::signing_payload_in(
                manager.epoch(),
                vote.phase,
                block_hash,
                vote.round,
                node_id,
            );
            vote.signature = signer.sign(&payload).unwrap_or_default();
            let self_action = manager.process_event(RoundEvent::Vote(vote.clone()));
            let msg = crate::network::Message::BftVote(vote);
            node.broadcast_message(&msg).await;
            matches!(
                self_action,
                ManagerAction::Round(RoundAction::Decide { .. })
            )
        }
        ManagerAction::Round(RoundAction::PhaseComplete { phase, qc }) => {
            log::info!(
                "BFT: phase {:?} complete with {} votes",
                phase,
                qc.voter_count()
            );
            // After phase completes, send our vote for the next phase.
            let next_phase = match phase {
                crate::consensus::bft::types::BftPhase::Prepare => {
                    Some(crate::consensus::bft::types::BftPhase::PreCommit)
                }
                crate::consensus::bft::types::BftPhase::PreCommit => {
                    Some(crate::consensus::bft::types::BftPhase::Commit)
                }
                _ => None,
            };
            if let (Some(next), Some(bh)) = (next_phase, qc.votes.first().map(|v| v.block_hash)) {
                let mut vote = VoteMessage {
                    block_hash: bh,
                    round: qc.round,
                    phase: next,
                    voter_id: node_id.to_string(),
                    signature: Vec::new(),
                };
                let payload =
                    VoteMessage::signing_payload_in(manager.epoch(), next, &bh, qc.round, node_id);
                vote.signature = signer.sign(&payload).unwrap_or_default();
                let self_action = manager.process_event(RoundEvent::Vote(vote.clone()));
                let msg = crate::network::Message::BftVote(vote);
                node.broadcast_message(&msg).await;
                if matches!(
                    self_action,
                    ManagerAction::Round(RoundAction::Decide { .. })
                ) {
                    return true;
                }
            }
            false
        }
        ManagerAction::Round(RoundAction::Decide {
            block_hash, round, ..
        }) => {
            log::info!(
                "BFT: DECIDED block {} at round {round}",
                hex::encode(block_hash)
            );
            true
        }
        ManagerAction::NewRound {
            round, leader_id, ..
        } => {
            let is_me = leader_id == node_id;
            log::info!(
                "BFT: round {round}, leader={leader_id}{}",
                if is_me { " (me)" } else { "" }
            );
            false
        }
        ManagerAction::Round(RoundAction::None) | ManagerAction::None => false,
    }
}

fn forget_committed(tx_pool: &std::sync::Mutex<TransactionPool>, block: &Block) {
    let mut pool = tx_pool.lock().unwrap_or_else(|e| e.into_inner());
    for tx in &block.transaction_data {
        pool.remove(&tx.id);
    }
}

fn attest_committed(attestor: Arc<BlockAttestor>, node: Arc<Node>, block: Block) {
    if !attestor.is_attester_at(block.height) {
        return;
    }
    tokio::spawn(async move {
        let height = block.height;
        match tokio::task::spawn_blocking(move || attestor.attest(&block)).await {
            Ok(Ok(attestation)) => {
                node.broadcast_message(&crate::network::Message::BlockAttestation(attestation))
                    .await
            }
            Ok(Err(reason)) => log::error!("BFT: {reason}"),
            Err(e) => log::error!("BFT: attestation task for block {height} panicked: {e}"),
        }
    });
}

fn certified_by_its_epoch(schedule: &EpochSchedule, block: &Block) -> Result<(), String> {
    verify_commit_qc(block, &schedule.anchors_at(block.height).commit_quorum()).map(|_| ())
}

fn seal_missing(attestor: Arc<BlockAttestor>, node: Arc<Node>, received: Vec<BlockAttestation>) {
    let other_attesters = attestor.other_attesters();
    tokio::spawn(async move {
        let sealing = tokio::task::spawn_blocking(move || {
            let schedule = attestor.schedule.clone();
            attestor.seal_missing(&received, |block| certified_by_its_epoch(&schedule, block))
        });
        match sealing.await {
            Ok(sealed) if sealed.is_empty() => {}
            Ok(sealed) => {
                wait_for_peers(&node, other_attesters).await;
                broadcast_seals(&node, &sealed, &[]).await
            }
            Err(e) => log::error!("BFT: sealing sweep panicked: {e}"),
        }
    });
}

const STARTUP_PEER_WAIT_SECS: u64 = 60;

fn seal_at_startup(attestor: Arc<BlockAttestor>, node: Arc<Node>) {
    tokio::spawn(async move {
        wait_for_peers(&node, attestor.other_attesters()).await;
        let sealing = tokio::task::spawn_blocking(move || {
            let schedule = attestor.schedule.clone();
            let sealed =
                attestor.seal_missing(&[], |block| certified_by_its_epoch(&schedule, block));
            (sealed, attestor.own_seals_to_resend())
        });
        match sealing.await {
            Ok((sealed, resent)) => broadcast_seals(&node, &sealed, &resent).await,
            Err(e) => log::error!("BFT: startup sealing panicked: {e}"),
        }
    });
}

fn known_peers(node: &Node) -> usize {
    let own_address = node.p2p_address();
    node.peers
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .filter(|peer| **peer != own_address)
        .count()
}

async fn wait_for_peers(node: &Node, expected: usize) {
    for _ in 0..STARTUP_PEER_WAIT_SECS {
        if known_peers(node) >= expected {
            return;
        }
        tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
    }
    log::warn!(
        "BFT: startup seals go out knowing {} of {expected} peers",
        known_peers(node)
    );
}

async fn broadcast_seals(node: &Node, sealed: &[BlockAttestation], resent: &[BlockAttestation]) {
    for attestation in sealed {
        log::info!(
            "BFT: sealed block {} missing its own seal",
            attestation.height
        );
    }
    if !resent.is_empty() {
        log::info!(
            "BFT: resending own seals of {} heights not yet sealed by every attester",
            resent.len()
        );
    }
    let outgoing: std::collections::BTreeSet<&BlockAttestation> =
        sealed.iter().chain(resent).collect();
    for attestation in outgoing {
        node.broadcast_message(&crate::network::Message::BlockAttestation(
            attestation.clone(),
        ))
        .await;
    }
}

async fn commit_block(
    mut block: Block,
    manager: &RoundManager<RegistryVerifier>,
    store: &Arc<dyn crate::storage::BlockStore>,
    node: &Arc<Node>,
    tx_pool: &std::sync::Mutex<TransactionPool>,
    attestor: Option<&Arc<BlockAttestor>>,
) {
    block.commit_qc = manager.highest_commit_qc().cloned();
    match crate::mining::persist_block(store.as_ref(), &block) {
        Ok(()) => {
            forget_committed(tx_pool, &block);
            log::info!("BFT: committed block {} with QC", block.height);
            if let Some(attestor) = attestor {
                attest_committed(attestor.clone(), node.clone(), block.clone());
            }
            let node = node.clone();
            let blk = block.clone();
            tokio::spawn(async move {
                node.broadcast_ordered_block(&blk).await;
            });
        }
        Err(e) => log::error!("BFT: failed to write block {}: {e}", block.height),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::bft::types::{BftPhase, QuorumCertificate};
    use crate::mining::block_hash;
    use crate::storage::{BlockStore, MemoryStore};
    use std::collections::HashMap;

    #[test]
    fn held_proposal_is_released_on_reaching_its_round_and_stale_ones_are_dropped() {
        let held = |round| {
            (
                round,
                BftEvent::Transaction(Transaction {
                    id: format!("round-{round}"),
                    block_height: 0,
                    timestamp: 0,
                    input_did: String::new(),
                    output_recipient: String::new(),
                    amount: 0,
                    state: String::new(),
                    fee: 0,
                    payload: None,
                }),
            )
        };
        let mut early = std::collections::BTreeMap::from([held(4), held(6), held(7)]);

        let released = take_ready_proposal(&mut early, 6);

        assert!(matches!(released, Some(BftEvent::Transaction(ref tx)) if tx.id == "round-6"));
        assert_eq!(early.keys().copied().collect::<Vec<_>>(), vec![7]);
        assert!(take_ready_proposal(&mut early, 6).is_none());
    }

    #[test]
    fn proposal_replayed_with_another_round_is_not_authentic() {
        use crate::consensus::bft::validator_registry::ValidatorRegistry;
        use crate::identity::signing::MlDsaSigningProvider;
        let leader = MlDsaSigningProvider::generate();
        let registry =
            ValidatorRegistry::from_map(HashMap::from([("v0".to_string(), leader.public_key())]));
        let verifier = RegistryVerifier::new(Arc::new(registry));
        let hash = [7u8; 32];
        let signature = leader
            .sign(&proposal_signing_payload(0, &hash, 4, "v0"))
            .unwrap();
        assert!(is_authentic_proposal(
            &verifier, "v0", 4, &hash, "v0", &signature
        ));
        assert!(!is_authentic_proposal(
            &verifier,
            "v0",
            1_000_000_000_000,
            &hash,
            "v0",
            &signature
        ));
        assert!(!is_authentic_proposal(&verifier, "v0", 4, &hash, "v0", &[]));
        assert!(!is_authentic_proposal(
            &verifier, "v1", 4, &hash, "v0", &signature
        ));
    }

    #[test]
    fn a_proposal_verifies_only_in_the_epoch_it_was_signed_in() {
        use crate::consensus::bft::validator_registry::ValidatorRegistry;
        use crate::identity::signing::MlDsaSigningProvider;
        let leader = MlDsaSigningProvider::generate();
        let registry = Arc::new(ValidatorRegistry::from_map(HashMap::from([(
            "v0".to_string(),
            leader.public_key(),
        )])));
        let hash = [7u8; 32];
        let signed_in = |epoch| {
            leader
                .sign(&proposal_signing_payload(epoch, &hash, 4, "v0"))
                .unwrap()
        };
        let authentic = |verifier_epoch, signature: &[u8]| {
            is_authentic_proposal(
                &RegistryVerifier::new(registry.clone()).in_epoch(verifier_epoch),
                "v0",
                4,
                &hash,
                "v0",
                signature,
            )
        };

        assert!(authentic(1, &signed_in(1)));
        assert!(!authentic(0, &signed_in(1)));
        assert!(!authentic(1, &signed_in(0)));
    }

    #[test]
    fn the_loop_decides_no_height_outside_the_epoch_it_runs_in() {
        let store: Arc<dyn BlockStore> = Arc::new(MemoryStore::new());
        let genesis = crate::consensus::epochs::Epoch {
            activation_height: 0,
            validator_ids: vec!["v0".into()],
            vote_keys: [("v0".to_string(), "aa".to_string())].into(),
            attester_keys: Default::default(),
            block_signers: ["aa".to_string()].into(),
        };
        let schedule = Arc::new(EpochSchedule::pinned_in(store.clone(), genesis.clone()).unwrap());
        let book = ProposalBook::new(store.clone(), schedule);
        store
            .write_validator_epoch(
                1,
                &crate::consensus::epochs::Epoch {
                    activation_height: 5,
                    ..genesis
                },
            )
            .unwrap();

        assert!(book.is_decidable(4, 0));
        assert!(!book.is_decidable(5, 0));
        assert!(!book.is_decidable(4, 1));
    }

    #[test]
    fn a_node_enters_the_next_epoch_only_once_it_holds_the_block_before_activation() {
        use crate::consensus::epochs::Epoch;
        use crate::identity::signing::MlDsaSigningProvider;
        let fixture = Fixture::with_genesis();
        let store: Arc<dyn BlockStore> = fixture.store.clone();
        let joining = MlDsaSigningProvider::generate();
        let genesis = Epoch {
            activation_height: 0,
            validator_ids: vec!["v0".into(), "v1".into()],
            vote_keys: [
                ("v0".to_string(), "aa".to_string()),
                ("v1".to_string(), "bb".to_string()),
            ]
            .into(),
            attester_keys: Default::default(),
            block_signers: Default::default(),
        };
        let schedule = Arc::new(EpochSchedule::pinned_in(store.clone(), genesis.clone()).unwrap());
        let mut replacing = genesis.clone();
        replacing.activation_height = 3;
        replacing
            .vote_keys
            .insert("v1".into(), hex::encode(joining.public_key()));
        store.write_validator_epoch(1, &replacing).unwrap();
        let book = ProposalBook::new(store.clone(), schedule.clone());
        let mut manager = RoundManager::with_ancestry(
            "v1".into(),
            genesis.validator_ids.clone(),
            schedule.verifier_at(0),
            RoundManagerConfig::default(),
            Box::new(book.ancestry.clone()),
        );
        fixture.mining.mine_block("leader", vec![]).unwrap();

        assert!(!enter_due_epochs(&mut manager, &book, "v1", &joining));
        assert_eq!(manager.epoch(), 0);
        assert!(!is_voting_member(&manager, "v1", &joining));

        fixture.mining.mine_block("leader", vec![]).unwrap();

        assert!(enter_due_epochs(&mut manager, &book, "v1", &joining));
        assert_eq!(manager.epoch(), 1);
        assert!(is_voting_member(&manager, "v1", &joining));
        assert!(!enter_due_epochs(&mut manager, &book, "v1", &joining));
    }

    struct Fixture {
        store: Arc<MemoryStore>,
        mining: MiningService,
        proposals: HashMap<[u8; 32], Block>,
    }

    impl Fixture {
        fn with_genesis() -> Self {
            let store = Arc::new(MemoryStore::new());
            let mining = MiningService::new(store.clone());
            mining.mine_block("genesis", vec![]).unwrap();
            Self {
                store,
                mining,
                proposals: HashMap::new(),
            }
        }

        fn propose(&mut self) -> Block {
            let block = self.mining.build_block("leader", vec![]).unwrap();
            self.proposals.insert(block_hash(&block), block.clone());
            block
        }

        fn reproposal_for(&self, block: &Block) -> Option<Block> {
            let qc = QuorumCertificate {
                epoch: 0,
                block_hash: block_hash(block),
                round: 3,
                phase: BftPhase::Prepare,
                votes: vec![],
            };
            reproposable_block(Some(&qc), &self.proposals, self.store.as_ref())
        }
    }

    #[test]
    fn committed_transactions_leave_the_mempool() {
        let fixture = Fixture::with_genesis();
        let pending = |id: &str| Transaction {
            id: id.to_string(),
            block_height: 0,
            timestamp: 0,
            input_did: "did:goya:a".into(),
            output_recipient: "did:goya:a".into(),
            amount: 0,
            state: "pending".into(),
            fee: 0,
            payload: None,
        };
        let pool = std::sync::Mutex::new(TransactionPool::new());
        pool.lock().unwrap().add(pending("kept")).unwrap();
        pool.lock().unwrap().add(pending("included")).unwrap();
        let block = fixture
            .mining
            .build_block("leader", vec![pending("included")])
            .unwrap();

        forget_committed(&pool, &block);

        let ids: Vec<_> = pool
            .lock()
            .unwrap()
            .all()
            .iter()
            .map(|tx| tx.id.clone())
            .collect();
        assert_eq!(ids, vec!["kept".to_string()]);
    }

    #[test]
    fn reproposes_undecided_high_qc_block_on_tip() {
        let mut fixture = Fixture::with_genesis();
        let pending = fixture.propose();

        let block = fixture.reproposal_for(&pending).unwrap();

        assert_eq!(block_hash(&block), block_hash(&pending));
    }

    #[test]
    fn builds_fresh_once_high_qc_block_is_decided() {
        let mut fixture = Fixture::with_genesis();
        let decided = fixture.propose();
        fixture.store.write_block(&decided).unwrap();

        assert!(fixture.reproposal_for(&decided).is_none());
    }

    #[test]
    fn builds_fresh_when_high_qc_block_is_off_the_tip() {
        let mut fixture = Fixture::with_genesis();
        let stale = fixture.propose();
        fixture.mining.mine_block("other", vec![]).unwrap();

        assert!(fixture.reproposal_for(&stale).is_none());
    }

    fn commit_qc_for(block: &Block) -> QuorumCertificate {
        QuorumCertificate {
            epoch: 0,
            block_hash: block_hash(block),
            round: 3,
            phase: BftPhase::Commit,
            votes: vec![],
        }
    }

    #[test]
    fn commits_the_certified_block_when_the_leader_equivocates() {
        let mut fixture = Fixture::with_genesis();
        let certified = fixture.propose();
        let equivocation = fixture
            .mining
            .build_block(
                "leader",
                vec![Transaction {
                    id: "equivocation".into(),
                    block_height: 0,
                    timestamp: 0,
                    input_did: "did:goya:a".into(),
                    output_recipient: "did:goya:a".into(),
                    amount: 0,
                    state: "pending".into(),
                    fee: 0,
                    payload: None,
                }],
            )
            .unwrap();
        fixture
            .proposals
            .insert(block_hash(&equivocation), equivocation.clone());

        let committed = certified_block(
            Some(equivocation),
            Some(&commit_qc_for(&certified)),
            &fixture.proposals,
        )
        .unwrap();

        assert_eq!(block_hash(&committed), block_hash(&certified));
    }

    #[test]
    fn commits_nothing_without_the_certified_body() {
        let fixture = Fixture::with_genesis();
        let unknown = fixture.mining.build_block("leader", vec![]).unwrap();

        assert!(
            certified_block(None, Some(&commit_qc_for(&unknown)), &fixture.proposals).is_none()
        );
        assert!(certified_block(Some(unknown), None, &fixture.proposals).is_none());
    }

    #[test]
    fn builds_fresh_without_high_qc_or_body() {
        let fixture = Fixture::with_genesis();
        let unknown = fixture.mining.build_block("leader", vec![]).unwrap();

        assert!(reproposable_block(None, &fixture.proposals, fixture.store.as_ref()).is_none());
        assert!(fixture.reproposal_for(&unknown).is_none());
    }

    fn production_part(path: &str) -> String {
        let source = std::fs::read_to_string(format!("{}/{path}", env!("CARGO_MANIFEST_DIR")))
            .unwrap_or_else(|e| panic!("reading {path}: {e}"));
        let end = source
            .find("#[cfg(test)]\nmod ")
            .unwrap_or_else(|| panic!("{path} has no test module"));
        source[..end].to_string()
    }

    fn function_body<'a>(source: &'a str, signature: &str) -> &'a str {
        let start = source
            .find(signature)
            .unwrap_or_else(|| panic!("{signature} not found"));
        let end = source[start..]
            .find("\n}\n")
            .map_or(source.len(), |end| start + end);
        &source[start..end]
    }

    fn first_arguments(source: &str, call: &str) -> Vec<String> {
        source
            .match_indices(call)
            .map(|(at, _)| {
                let rest = &source[at + call.len()..];
                rest[..rest.find(',').unwrap()].trim().to_string()
            })
            .collect()
    }

    #[test]
    fn votes_are_signed_only_in_the_epoch_the_node_entered() {
        let controller = production_part("src/consensus/controller.rs");
        let round_manager = production_part("src/consensus/bft/round_manager.rs");

        assert_eq!(controller.matches(".enter_epoch(").count(), 1);
        assert!(function_body(&controller, "fn enter_due_epochs(").contains(".enter_epoch("));
        assert_eq!(round_manager.matches("&mut self.verifier").count(), 1);
        assert!(!round_manager.contains("self.verifier ="));
        assert!(function_body(&round_manager, "pub fn enter_epoch(").contains("&mut self.verifier"));

        let constructions = first_arguments(&controller, "RoundManager::with_ancestry(");
        assert_eq!(constructions.len(), 1);
        assert!(controller.contains("schedule.verifier_at(0),\n        config,"));

        let mut signed_in = first_arguments(&controller, "VoteMessage::signing_payload_in(");
        signed_in.extend(first_arguments(
            &controller,
            ".sign(&proposal_signing_payload(",
        ));
        signed_in.extend(first_arguments(
            &controller,
            ".sign(&timeout_signing_payload(",
        ));
        assert_eq!(signed_in.len(), 5, "{signed_in:?}");
        assert!(
            signed_in.iter().all(|epoch| epoch == "manager.epoch()"),
            "{signed_in:?}"
        );
    }
}
