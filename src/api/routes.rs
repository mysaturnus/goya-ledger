use actix_web::{web, Scope};

#[cfg(feature = "evm")]
use crate::api::handlers::evm;
use crate::api::handlers::{
    acl, algorithm_quarantine, alias, audit, billing, blocks, chain, chaincode, channels,
    compliance, credentials, crl, discovery, events, forensic, gateway, identity, identity_session,
    identity_vault, intelligence, interop, issuers, legal_oracle, msp, network, notarize, ocsp,
    oid4vci, oid4vp, oracle, organizations, pentest, pin, policy, private_data, regulatory,
    snapshots, stats, stress, stripe, transactions, tsa, tsl, utilities, validator_set, vault, zkp,
};

/// API routes configuration
pub struct ApiRoutes;

impl ApiRoutes {
    /// Full configuration: metrics + standalone `/api/v1` scope with scaffold routes.
    /// Used by integration tests that don't load the legacy router.
    pub fn configure(cfg: &mut web::ServiceConfig) {
        Self::configure_metrics(cfg);
        cfg.service(Self::register(web::scope("/api/v1")));
    }

    /// Only register the `/metrics` endpoint (used in production where legacy
    /// router owns the `/api/v1` scope and calls `ApiRoutes::register`).
    pub fn configure_metrics(cfg: &mut web::ServiceConfig) {
        cfg.service(utilities::get_metrics)
            .route("/swagger", web::get().to(utilities::swagger_ui));
    }

    /// Register all scaffold routes into an existing `/api/v1` scope.
    ///
    /// Uses `configure()` closures to break the type chain and avoid
    /// stack overflow from deeply nested Actix generic wrappers.
    pub fn register(scope: Scope) -> Scope {
        scope
            // Sub-scoped (have their own path prefix)
            .service(Self::blocks_routes())
            .service(Self::store_blocks_routes())
            .service(Self::chain_routes())
            .service(Self::credentials_routes())
            // Break the chain with configure() to limit generic nesting depth
            .configure(Self::register_store_handlers)
            .configure(Self::register_tx_handlers)
            .configure(Self::register_infra_handlers)
    }

    fn register_store_handlers(cfg: &mut web::ServiceConfig) {
        cfg.service(transactions::store_get_transaction)
            .service(identity::revoke_identity)
            .service(identity::verify_signature)
            .service(identity::rotate_key)
            .service(validator_set::submit_validator_set_change)
            .service(validator_set::get_validator_set)
            .service(identity::upgrade_identity)
            .service(identity_vault::add_vault_entry)
            .service(identity_vault::revoke_vault_entry)
            .service(identity_vault::commit_recovery_key)
            .service(identity_vault::bind_civil_anchor)
            .service(algorithm_quarantine::algorithm_quarantine_status)
            .service(algorithm_quarantine::order_algorithm_quarantine)
            .service(identity::get_identity_methods)
            .service(identity::store_write_identity)
            .service(identity::store_list_identities)
            .service(identity::store_get_identity)
            .service(identity::auth_challenge)
            .service(identity::auth_verify)
            .service(identity::session_key)
            .service(identity_session::redeem_session)
            .service(identity_session::verify_subject_signature)
            .service(identity_session::subject_status)
            .service(credentials::store_write_credential)
            .service(credentials::store_revoke_credential)
            .service(credentials::store_list_credentials)
            .service(credentials::store_get_credential)
            .service(credentials::store_get_credentials_by_subject)
            .service(credentials::store_get_credentials_by_issuer)
            .service(organizations::store_create_organization)
            .service(organizations::store_list_organizations)
            .service(organizations::store_get_organization)
            .service(organizations::store_set_policy)
            .service(organizations::store_get_policy);
    }

    fn register_tx_handlers(cfg: &mut web::ServiceConfig) {
        cfg.service(transactions::get_mempool)
            .service(transactions::get_tx_by_id)
            .service(blocks::explorer_list_blocks)
            .service(blocks::explorer_get_block)
            .service(channels::create_channel)
            .service(channels::list_channels)
            .service(channels::update_channel_config)
            .service(channels::get_channel_config)
            .service(channels::get_channel_config_history)
            .service(msp::revoke_serial)
            .service(msp::get_msp_info)
            .service(gateway::gateway_submit);
    }

    fn register_infra_handlers(cfg: &mut web::ServiceConfig) {
        cfg.service(private_data::register_collection)
            .service(private_data::put_private_data)
            .service(private_data::get_private_data)
            .service(chaincode::install_chaincode)
            .service(chaincode::approve_chaincode)
            .service(chaincode::commit_chaincode)
            .service(chaincode::simulate_chaincode)
            .service(chaincode::invoke_chaincode)
            .service(chaincode::get_sandbox_report)
            .service(discovery::get_endorsers)
            .service(discovery::get_channel_peers)
            .service(discovery::post_register_peer)
            .service(events::events_blocks)
            .service(events::events_blocks_filtered)
            .service(events::events_blocks_private)
            .service(acl::list_acls)
            .service(acl::get_acl)
            .service(snapshots::create_snapshot)
            .service(snapshots::list_snapshots)
            .service(snapshots::download_snapshot)
            .service(audit::list_audit_entries)
            .service(audit::export_audit_csv);
        #[cfg(feature = "evm")]
        cfg.service(evm::evm_static_call)
            .service(evm::evm_list_contracts);
        cfg.service(pin::generate_pin).service(pin::verify_pin);
        // Commitment-based attribute verification
        cfg.service(zkp::prove_commitment)
            .service(zkp::verify_commitment);
        // Oracle, forensic, compliance
        cfg.service(oracle::get_oracle_feed)
            .service(oracle::list_oracle_feeds)
            .service(oracle::list_oracle_nodes)
            .service(oracle::oracle_status)
            .service(oracle::register_oracle);
        // Legal oracle
        cfg.service(legal_oracle::query_legal_oracle)
            .service(legal_oracle::list_legal_oracle_records)
            .service(legal_oracle::get_legal_oracle_record)
            .service(forensic::forensic_timeline)
            .service(forensic::forensic_security)
            .service(forensic::forensic_export)
            .service(forensic::forensic_replay)
            .service(forensic::forensic_integrity)
            .service(intelligence::detect_anomalies)
            .service(intelligence::evaluate_risk)
            .service(intelligence::detect_patterns)
            .service(compliance::validate_pacs008)
            .service(compliance::validate_pacs002)
            .service(compliance::validate_pacs004)
            .service(compliance::validate_pain001)
            .service(compliance::validate_pain002)
            .service(compliance::validate_camt053)
            .service(compliance::validate_camt052)
            .service(compliance::list_countries)
            .service(compliance::list_currencies)
            .service(regulatory::run_checks)
            .service(regulatory::compliance_report)
            .service(stress::stress_report)
            .service(pentest::pentest_report);
        // W3C interoperability (DID Resolution)
        // Note: get_credential_as_vc is registered in credentials_routes() scope
        cfg.service(interop::resolve_did);
        // Vault (encrypted wallet backup + recovery)
        cfg.service(vault::vault_store)
            .service(vault::vault_challenge)
            .service(vault::vault_read);
        // Alias registry (zero-knowledge alias system)
        cfg.service(alias::alias_register)
            .service(alias::alias_resolve)
            .service(alias::alias_by_did)
            .service(alias::alias_revoke);
        // Notarization (Proof of Existence)
        cfg.service(notarize::submit_notarization)
            .service(notarize::verify_notarization)
            .service(notarize::get_notarization_receipt)
            .service(notarize::get_notarization)
            .service(notarize::list_notarizations)
            .service(notarize::transfer_document)
            .service(notarize::get_document_owner)
            .service(notarize::get_document_provenance)
            .service(notarize::sign_seal)
            .service(notarize::verify_fes_bulk);
        // TSA (Time Stamping Authority — RFC 3161)
        cfg.service(tsa::request_timestamp)
            .service(tsa::request_timestamp_der)
            .service(tsa::tsa_policy)
            .service(tsa::verify_timestamp);
        // CP/CPS Policy (RFC 3647 / ETSI TS 102 042)
        cfg.service(policy::get_cp)
            .service(policy::get_cps)
            .service(policy::get_cp_document)
            .service(policy::get_cps_document)
            .service(policy::get_oids);
        // OCSP Responder (RFC 6960)
        cfg.service(ocsp::ocsp_query)
            .service(ocsp::ocsp_query_der)
            .service(ocsp::ocsp_status);
        // CRL Distribution Point (RFC 5280 §5)
        cfg.service(crl::get_crl_der).service(crl::get_crl_pem);
        // Trust Service List (ETSI TS 119 612)
        cfg.service(tsl::get_tsl);
        // OpenID4VCI (EUDI Wallet credential issuance)
        cfg.service(oid4vci::issuer_metadata)
            .service(oid4vci::oauth_as_metadata)
            .service(oid4vci::token_endpoint)
            .service(oid4vci::credential_endpoint)
            .service(oid4vci::deferred_credential_endpoint)
            .service(oid4vci::nonce_endpoint)
            .service(oid4vci::credential_offer_endpoint)
            .service(oid4vci::credential_offer_get);
        cfg.service(issuers::register_credential_key)
            .service(issuers::get_credential_key)
            .service(issuers::list_pending_issuances)
            .service(issuers::deliver_issuance)
            .service(issuers::publish_status_list)
            .service(issuers::get_status_list)
            .route(
                "/issuers/{did}/.well-known/jwt-vc-issuer",
                web::get().to(issuers::jwt_vc_issuer_metadata),
            );
        // OpenID4VP (EUDI Wallet credential presentation)
        cfg.service(oid4vp::create_request)
            .service(oid4vp::get_request)
            .service(oid4vp::submit_response);
        // Stats
        cfg.service(stats::get_stats);
        // Network (peers, sync, mine)
        cfg.service(network::get_peers)
            .service(network::connect_peer)
            .service(network::mine_block);
        // Billing (API key management)
        cfg.service(billing::create_api_key)
            .service(billing::deactivate_api_key)
            .service(billing::get_billing_usage);
        // Stripe (checkout, webhook)
        cfg.service(stripe::create_checkout)
            .service(stripe::stripe_webhook);
        // Utilities (health, version, openapi)
        cfg.route("/health", web::get().to(utilities::health_check))
            .route("/version", web::get().to(utilities::get_version))
            .route("/openapi.json", web::get().to(utilities::get_openapi));
    }

    fn blocks_routes() -> Scope {
        web::scope("/blocks")
            .service(blocks::create_block)
            .service(blocks::list_blocks)
            .service(blocks::get_block_by_index)
            .service(blocks::get_block_attestations)
            .service(blocks::get_block_by_hash)
    }

    fn store_blocks_routes() -> Scope {
        web::scope("/store/blocks")
            .service(blocks::store_list_blocks)
            .service(blocks::store_latest_height)
            .service(blocks::store_get_block)
            .service(transactions::store_get_transactions_by_block)
    }

    fn chain_routes() -> Scope {
        web::scope("/chain")
            .service(chain::verify_chain)
            .service(chain::get_blockchain_info)
    }

    fn credentials_routes() -> Scope {
        web::scope("/credentials").service(interop::get_credential_as_vc)
    }
}

/// Light client routes — Starter tier only.
///
/// Exposes: notarization, identity, credentials, audit, chain info,
/// commitment verification, health, version, and openapi. Everything else is excluded.
pub struct LightRoutes;

impl LightRoutes {
    /// Full configuration for light mode: metrics + restricted `/api/v1` scope.
    pub fn configure(cfg: &mut web::ServiceConfig) {
        ApiRoutes::configure_metrics(cfg);
        cfg.service(Self::register(web::scope("/api/v1")));
    }

    /// Register only Starter-tier routes into an `/api/v1` scope.
    pub fn register(scope: Scope) -> Scope {
        scope
            .service(Self::chain_routes())
            .service(Self::credentials_routes())
            .configure(Self::register_starter_handlers)
    }

    fn register_starter_handlers(cfg: &mut web::ServiceConfig) {
        // Identity (DID management)
        cfg.service(identity::store_write_identity)
            .service(identity::store_list_identities)
            .service(identity::store_get_identity)
            .service(identity::rotate_key)
            .service(identity::upgrade_identity)
            .service(identity::verify_signature)
            .service(identity_vault::add_vault_entry)
            .service(identity_vault::revoke_vault_entry)
            .service(identity_vault::commit_recovery_key)
            .service(identity_vault::bind_civil_anchor)
            .service(identity::auth_challenge)
            .service(identity::auth_verify)
            .service(identity::session_key)
            .service(identity_session::redeem_session)
            .service(identity_session::verify_subject_signature)
            .service(identity_session::subject_status);
        // Credentials (VCs)
        cfg.service(credentials::store_write_credential)
            .service(credentials::store_revoke_credential)
            .service(credentials::store_list_credentials)
            .service(credentials::store_get_credential)
            .service(credentials::store_get_credentials_by_subject)
            .service(credentials::store_get_credentials_by_issuer);
        // Notarization (Proof of Existence)
        cfg.service(notarize::submit_notarization)
            .service(notarize::verify_notarization)
            .service(notarize::get_notarization_receipt)
            .service(notarize::get_notarization)
            .service(notarize::list_notarizations)
            .service(notarize::transfer_document)
            .service(notarize::get_document_owner)
            .service(notarize::get_document_provenance)
            .service(notarize::sign_seal)
            .service(notarize::verify_fes_bulk);
        // Audit trail
        cfg.service(audit::list_audit_entries)
            .service(audit::export_audit_csv);
        // Commitment-based attribute verification
        cfg.service(zkp::prove_commitment)
            .service(zkp::verify_commitment);
        // W3C interop
        cfg.service(interop::resolve_did);
        // Alias
        cfg.service(alias::alias_register)
            .service(alias::alias_resolve)
            .service(alias::alias_by_did)
            .service(alias::alias_revoke);
        // Utilities (health, version, openapi)
        cfg.route("/health", web::get().to(utilities::health_check))
            .route("/version", web::get().to(utilities::get_version))
            .route("/openapi.json", web::get().to(utilities::get_openapi));
    }

    fn chain_routes() -> Scope {
        web::scope("/chain")
            .service(chain::verify_chain)
            .service(chain::get_blockchain_info)
    }

    fn credentials_routes() -> Scope {
        web::scope("/credentials").service(interop::get_credential_as_vc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_structs_are_zst() {
        assert_eq!(std::mem::size_of::<ApiRoutes>(), 0);
        assert_eq!(std::mem::size_of::<LightRoutes>(), 0);
    }
}
