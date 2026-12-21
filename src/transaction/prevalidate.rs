use crate::storage::errors::StorageResult;
use crate::storage::traits::{
    AliasEntry, Block, BlockAttestation, BlockStore, Credential, IdentityRecord, Invitation,
    IssuerCredentialKey, IssuerStatusList, NotarizationEntry, OwnershipTransfer, StateVersion,
    Transaction, TxPayload,
};

pub fn prevalidate_signed_payload(store: &dyn BlockStore, tx: &Transaction) -> Result<(), String> {
    if matches!(tx.payload, None | Some(TxPayload::Transfer { .. })) {
        return Err(format!("transaction {} carries no signed payload", tx.id));
    }
    let next_height = store.get_latest_height().unwrap_or(0) + 1;
    let as_mined = Transaction {
        block_height: next_height,
        state: "confirmed".to_string(),
        ..tx.clone()
    };
    super::apply_tx_payload(&ReadOnlyStore(store), &as_mined)
        .map_err(|e| format!("transaction {} payload rejected: {e}", tx.id))
}

struct ReadOnlyStore<'a>(&'a dyn BlockStore);

impl BlockStore for ReadOnlyStore<'_> {
    fn write_block(&self, _block: &Block) -> StorageResult<()> {
        Ok(())
    }
    fn read_block(&self, height: u64) -> StorageResult<Block> {
        self.0.read_block(height)
    }
    fn write_transaction(&self, _tx: &Transaction) -> StorageResult<()> {
        Ok(())
    }
    fn read_transaction(&self, tx_id: &str) -> StorageResult<Transaction> {
        self.0.read_transaction(tx_id)
    }
    fn write_identity(&self, _identity: &IdentityRecord) -> StorageResult<()> {
        Ok(())
    }
    fn read_identity(&self, did: &str) -> StorageResult<IdentityRecord> {
        self.0.read_identity(did)
    }
    fn list_identities(&self) -> StorageResult<Vec<IdentityRecord>> {
        self.0.list_identities()
    }
    fn write_civil_anchor(&self, _anchor_hash: &str, _did: &str) -> StorageResult<()> {
        Ok(())
    }
    fn resolve_by_civil_anchor(&self, anchor_hash: &str) -> StorageResult<String> {
        self.0.resolve_by_civil_anchor(anchor_hash)
    }
    fn write_credential(&self, _credential: &Credential) -> StorageResult<()> {
        Ok(())
    }
    fn read_credential(&self, cred_id: &str) -> StorageResult<Credential> {
        self.0.read_credential(cred_id)
    }
    fn list_credentials(&self) -> StorageResult<Vec<Credential>> {
        self.0.list_credentials()
    }
    fn write_issuer_credential_key(
        &self,
        _registration: &IssuerCredentialKey,
    ) -> StorageResult<()> {
        Ok(())
    }
    fn read_issuer_credential_key(&self, did: &str) -> StorageResult<IssuerCredentialKey> {
        self.0.read_issuer_credential_key(did)
    }
    fn write_issuer_status_list(&self, _status_list: &IssuerStatusList) -> StorageResult<()> {
        Ok(())
    }
    fn read_issuer_status_list(&self, did: &str, list_id: &str) -> StorageResult<IssuerStatusList> {
        self.0.read_issuer_status_list(did, list_id)
    }
    fn write_algorithm_quarantine(
        &self,
        _state: &crate::crypto::quarantine::AlgorithmQuarantine,
    ) -> StorageResult<()> {
        Ok(())
    }
    fn read_algorithm_quarantine(
        &self,
    ) -> StorageResult<crate::crypto::quarantine::AlgorithmQuarantine> {
        self.0.read_algorithm_quarantine()
    }
    fn write_genesis_epoch(&self, _epoch: &crate::consensus::epochs::Epoch) -> StorageResult<()> {
        Ok(())
    }
    fn read_genesis_epoch(&self) -> StorageResult<Option<crate::consensus::epochs::Epoch>> {
        self.0.read_genesis_epoch()
    }
    fn write_validator_epoch(
        &self,
        _number: u64,
        _epoch: &crate::consensus::epochs::Epoch,
    ) -> StorageResult<()> {
        Ok(())
    }
    fn validator_epochs(&self) -> StorageResult<Vec<(u64, crate::consensus::epochs::Epoch)>> {
        self.0.validator_epochs()
    }
    fn chain_state_digest(&self) -> StorageResult<String> {
        self.0.chain_state_digest()
    }
    fn write_batch(&self, _blocks: &[Block], _txs: &[Transaction]) -> StorageResult<()> {
        Ok(())
    }
    fn get_latest_height(&self) -> StorageResult<u64> {
        self.0.get_latest_height()
    }
    fn block_exists(&self, height: u64) -> StorageResult<bool> {
        self.0.block_exists(height)
    }
    fn transactions_by_block_height(&self, height: u64) -> StorageResult<Vec<Transaction>> {
        self.0.transactions_by_block_height(height)
    }
    fn credentials_by_subject_did(&self, subject_did: &str) -> StorageResult<Vec<Credential>> {
        self.0.credentials_by_subject_did(subject_did)
    }
    fn credentials_by_issuer_did(&self, issuer_did: &str) -> StorageResult<Vec<Credential>> {
        self.0.credentials_by_issuer_did(issuer_did)
    }
    fn mark_tx_seen(&self, _tx_id: &str, _timestamp: u64) -> StorageResult<()> {
        Ok(())
    }
    fn is_tx_seen(&self, tx_id: &str) -> StorageResult<bool> {
        self.0.is_tx_seen(tx_id)
    }
    fn load_seen_txs(&self) -> StorageResult<Vec<(String, u64)>> {
        self.0.load_seen_txs()
    }
    fn cleanup_seen_txs(&self, _max_age_secs: u64) -> StorageResult<u64> {
        Ok(0)
    }
    fn write_vault(&self, _did: &str, _encrypted_wallet: &serde_json::Value) -> StorageResult<()> {
        Ok(())
    }
    fn read_vault(&self, did: &str) -> StorageResult<serde_json::Value> {
        self.0.read_vault(did)
    }
    fn write_block_attestation(&self, _attestation: &BlockAttestation) -> StorageResult<()> {
        Ok(())
    }
    fn block_attestations(&self, height: u64) -> StorageResult<Vec<BlockAttestation>> {
        self.0.block_attestations(height)
    }
    fn write_notarization(&self, _entry: &NotarizationEntry) -> StorageResult<()> {
        Ok(())
    }
    fn read_notarization(&self, id: &str) -> StorageResult<NotarizationEntry> {
        self.0.read_notarization(id)
    }
    fn read_notarization_by_hash(&self, content_hash: &str) -> StorageResult<NotarizationEntry> {
        self.0.read_notarization_by_hash(content_hash)
    }
    fn list_notarizations(&self, signer: Option<&str>) -> StorageResult<Vec<NotarizationEntry>> {
        self.0.list_notarizations(signer)
    }
    fn write_ownership_transfer(&self, _transfer: &OwnershipTransfer) -> StorageResult<()> {
        Ok(())
    }
    fn read_ownership_transfers(
        &self,
        content_hash: &str,
    ) -> StorageResult<Vec<OwnershipTransfer>> {
        self.0.read_ownership_transfers(content_hash)
    }
    fn write_alias(&self, _entry: &AliasEntry) -> StorageResult<()> {
        Ok(())
    }
    fn read_alias(&self, commitment: &str) -> StorageResult<AliasEntry> {
        self.0.read_alias(commitment)
    }
    fn read_alias_by_did(&self, did: &str) -> StorageResult<AliasEntry> {
        self.0.read_alias_by_did(did)
    }
    fn delete_alias(&self, _commitment: &str) -> StorageResult<()> {
        Ok(())
    }
    fn write_state_version(&self, _key: &str, _version: &StateVersion) -> StorageResult<()> {
        Ok(())
    }
    fn read_state_version(&self, key: &str) -> StorageResult<StateVersion> {
        self.0.read_state_version(key)
    }
    fn write_invitation(&self, _invitation: &Invitation) -> StorageResult<()> {
        Ok(())
    }
    fn read_invitation(&self, id: &str) -> StorageResult<Invitation> {
        self.0.read_invitation(id)
    }
    fn list_invitations_by_commitment(
        &self,
        to_commitment: &str,
    ) -> StorageResult<Vec<Invitation>> {
        self.0.list_invitations_by_commitment(to_commitment)
    }
    fn list_invitations_by_sender(&self, from_did: &str) -> StorageResult<Vec<Invitation>> {
        self.0.list_invitations_by_sender(from_did)
    }
    fn calculate_balance(&self, address: &str) -> StorageResult<u64> {
        self.0.calculate_balance(address)
    }
    fn transactions_for_address(&self, address: &str) -> StorageResult<Vec<Transaction>> {
        self.0.transactions_for_address(address)
    }
    fn list_blocks(&self, offset: usize, limit: usize) -> StorageResult<(Vec<Block>, usize)> {
        self.0.list_blocks(offset, limit)
    }
    fn write_lexcontract(
        &self,
        _contract: &crate::lexchain::types::LexContract,
    ) -> StorageResult<()> {
        Ok(())
    }
    fn read_lexcontract(&self, id: &str) -> StorageResult<crate::lexchain::types::LexContract> {
        self.0.read_lexcontract(id)
    }
    fn list_lexcontracts(&self) -> StorageResult<Vec<crate::lexchain::types::LexContract>> {
        self.0.list_lexcontracts()
    }
}
