use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const SWEEP_TABLE: &str = "tools/arena/scenarios/replay-sweep.json";
const ROUTE_MACROS: [&str; 4] = ["#[post(\"", "#[put(\"", "#[delete(\"", "#[patch(\""];

const QUARANTINE_TABLE: &str = "src/api/handlers/algorithm_quarantine.rs";
const BINDING_TABLE: &str = "src/api/handlers/signed_route_binding/rows.rs";

const SWITCHED_OFF_HANDLERS: [&str; 53] = [
    "notarize_pdf",
    "verify_document",
    "verify_raw_document",
    "respond_invitation",
    "create_invitation",
    "sign_contract",
    "set_acl",
    "evm_deploy",
    "evm_call",
    "submit_contact",
    "list_contacts",
    "supply",
    "fee",
    "inflation",
    "get_validators",
    "get_validator",
    "get_my_stake",
    "create_transaction",
    "lock_savings",
    "release_savings",
    "list_savings",
    "get_account",
    "get_wallet_balance",
    "create_wallet",
    "get_wallet_transactions",
    "initiate_transfer",
    "process_inbound",
    "get_transfer_status",
    "list_chains",
    "get_balances",
    "deploy_contract_debug",
    "deploy_contract",
    "get_all_contracts",
    "get_contract",
    "execute_contract_function",
    "get_contract_balance",
    "get_contract_allowance",
    "get_contract_total_supply",
    "get_nft_owner",
    "get_nft_token_uri",
    "get_nft_approved",
    "get_nft_metadata",
    "set_nft_metadata",
    "get_nft_balance",
    "get_nft_total_supply",
    "get_nft_tokens_of_owner",
    "get_nft_token_by_index",
    "get_node_tracking",
    "get_airdrop_statistics",
    "get_eligible_nodes",
    "get_eligibility_info",
    "get_claim_history",
    "get_airdrop_tiers",
];

const UNSIGNED_WRITE_HANDLERS: [(&str, &str); 39] = [
    (
        "submit_validator_set_change",
        "the body carries the active epoch's validator quorum ML-DSA signatures and each joining validator's ML-DSA and SLH-DSA proofs of possession, checked before queueing and again when the block applies it; refused on mainnet until validator set activation ships",
    ),
    (
        "verify_pin",
        "checks a PIN against its stored hash; five failed attempts void the PIN",
    ),
    (
        "alias_resolve",
        "read-only lookup of an alias commitment; writes nothing",
    ),
    (
        "auth_challenge",
        "issues a short-lived single-use challenge for an existing DID",
    ),
    (
        "create_api_key",
        "API keys are optional in-memory quota counters; minting one grants no access",
    ),
    (
        "deactivate_api_key",
        "only the holder of an API key can deactivate it; in-memory flag",
    ),
    (
        "create_checkout",
        "creates a Stripe checkout session with the operator's key; stores nothing on the node",
    ),
    (
        "stripe_webhook",
        "the Stripe-Signature HMAC is verified before the event is logged; nothing else is written",
    ),
    (
        "submit_response",
        "verifies a presentation against issuer keys registered on the ledger; stores nothing",
    ),
    (
        "token_endpoint",
        "OID4VCI token endpoint; the pre-authorized code is single use",
    ),
    (
        "credential_endpoint",
        "needs an access token and a proof JWT over a single-use c_nonce",
    ),
    (
        "deferred_credential_endpoint",
        "returns a credential only to the access token that requested it",
    ),
    (
        "nonce_endpoint",
        "issues a short-lived single-use c_nonce",
    ),
    (
        "deliver_issuance",
        "the credential must be signed by the issuer's ledger-registered key",
    ),
    (
        "publish_status_list",
        "the status list JWT must be signed by the issuer's registered key and its iat must increase",
    ),
    (
        "evm_static_call",
        "read-only EVM call; writes nothing",
    ),
    (
        "detect_anomalies",
        "pure computation over the request body; stores nothing",
    ),
    (
        "evaluate_risk",
        "pure computation over the request body; stores nothing",
    ),
    (
        "detect_patterns",
        "pure computation over the request body; stores nothing",
    ),
    (
        "forensic_export",
        "read-only export of the local audit log; writes nothing",
    ),
    (
        "sign_seal",
        "the node seals only a payload the signer's registered key signed; stores nothing",
    ),
    (
        "verify_fes_bulk",
        "read-only verification of notarization records",
    ),
    (
        "ocsp_query",
        "RFC 6960 status query; stores nothing",
    ),
    (
        "ocsp_query_der",
        "RFC 6960 status query; stores nothing",
    ),
    (
        "request_timestamp",
        "RFC 3161 timestamp over a caller hash; open by protocol design",
    ),
    (
        "request_timestamp_der",
        "RFC 3161 timestamp over a caller hash; open by protocol design",
    ),
    (
        "prove_commitment",
        "computes a commitment from caller-supplied values; the node attests nothing",
    ),
    (
        "verify_commitment",
        "verifies a commitment presentation; stores no claim data",
    ),
    (
        "query_legal_oracle",
        "no legal sources are registered at startup; queries answer not found",
    ),
    (
        "redeem_session",
        "the session token must be node-signed, unexpired and unredeemed",
    ),
    (
        "subject_status",
        "read-only active check of a pairwise subject",
    ),
    (
        "validate_camt052",
        "pure validation of an ISO 20022 message; stores nothing",
    ),
    (
        "validate_camt053",
        "pure validation of an ISO 20022 message; stores nothing",
    ),
    (
        "validate_pacs002",
        "pure validation of an ISO 20022 message; stores nothing",
    ),
    (
        "validate_pacs004",
        "pure validation of an ISO 20022 message; stores nothing",
    ),
    (
        "validate_pacs008",
        "pure validation of an ISO 20022 message; stores nothing",
    ),
    (
        "validate_pain001",
        "pure validation of an ISO 20022 message; stores nothing",
    ),
    (
        "validate_pain002",
        "pure validation of an ISO 20022 message; stores nothing",
    ),
    (
        "vault_challenge",
        "issues a short-lived challenge; reading the vault also needs the owner's signature",
    ),
];

const QUARANTINE_EXEMPT_HANDLERS: [(&str, &str); 4] = [
    (
        "order_algorithm_quarantine",
        "the algorithm authority signs with SLH-DSA-SHAKE-128f, which cannot be quarantined, so a quarantine can always be lifted",
    ),
    (
        "verify_signature",
        "verifies an existing signature and stores nothing; quarantine never invalidates history",
    ),
    (
        "verify_subject_signature",
        "verifies an existing pairwise signature and stores nothing; quarantine never invalidates history",
    ),
    (
        "verify_timestamp",
        "verifies an existing timestamp token and stores nothing; quarantine never invalidates history",
    ),
];

const BINDING_EXEMPT_HANDLERS: [(&str, &str); 1] = [(
    "order_algorithm_quarantine",
    "only the offline mainnet SLH-DSA-SHAKE-128f authority key signs an order the route accepts, so no test holds the owner key; crypto::quarantine proves another authority key is refused",
)];

const UNSWEPT_SIGNED_HANDLERS: [(&str, &str); 10] = [
    (
        "generate_pin",
        "returns a fresh PIN only to the key holder; the single-use challenge is removed before the signature is checked",
    ),
    (
        "order_algorithm_quarantine",
        "a replayed order is refused with 409 by its sequence and writes nothing; the Arena cannot sign SLH-DSA yet",
    ),
    (
        "upgrade_identity",
        "replaying the same upgrade answers already_hybrid and writes nothing, another key is refused with 409; the Arena cannot sign SLH-DSA yet",
    ),
    (
        "verify_signature",
        "answers whether a signature verifies, stores nothing",
    ),
    (
        "verify_subject_signature",
        "answers whether a pairwise signature verifies, stores nothing",
    ),
    (
        "verify_timestamp",
        "answers whether a timestamp token verifies, stores nothing",
    ),
    (
        "vault_read",
        "reads only; the single-use challenge is removed before the signature is checked",
    ),
    (
        "auth_verify",
        "returns a stateless session token; the single-use challenge is removed before the signature is checked",
    ),
    (
        "credential_offer_endpoint",
        "open finding: offers live in memory with no read route, so a replay inside the 300 s window cannot be observed",
    ),
    (
        "create_request",
        "a replay inside the 300 s window only opens another request for the same verifier and query; requests live in memory for 600 s, answer one response and are capped",
    ),
];

fn rust_files(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("reading {}: {e}", dir.display()))
        .flat_map(|entry| {
            let path = entry.unwrap().path();
            if path.is_dir() {
                rust_files(&path)
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                vec![path]
            } else {
                vec![]
            }
        })
        .collect()
}

fn last_segment(type_path: &str) -> String {
    let name = type_path.rsplit('<').next().unwrap_or(type_path);
    name.rsplit("::").next().unwrap_or(name).trim().to_string()
}

struct StructFields {
    has_signature: bool,
    flattened: Vec<String>,
}

fn parse_structs(source: &str) -> BTreeMap<String, StructFields> {
    let mut structs = BTreeMap::new();
    let mut rest = source;
    while let Some(start) = rest.find("struct ") {
        let after = &rest[start + "struct ".len()..];
        let name: String = after
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        let Some(open) = after.find(['{', ';', '(']) else {
            break;
        };
        rest = &after[open + 1..];
        if after.as_bytes()[open] != b'{' || name.is_empty() {
            continue;
        }
        let body = &rest[..rest.find("\n}").unwrap_or(rest.len())];
        let mut fields = StructFields {
            has_signature: false,
            flattened: vec![],
        };
        let mut is_flattened = false;
        for line in body.lines().map(str::trim) {
            if line.starts_with("#[serde(") && line.contains("flatten") {
                is_flattened = true;
                continue;
            }
            let Some((field, field_type)) = line.trim_start_matches("pub ").split_once(':') else {
                continue;
            };
            let field = field.trim();
            if field == "signature" || field.ends_with("_signature") {
                fields.has_signature = true;
            }
            if is_flattened {
                fields
                    .flattened
                    .push(last_segment(field_type.trim_end_matches(',')));
            }
            is_flattened = false;
        }
        structs.insert(name, fields);
    }
    structs
}

fn signed_types(structs: &BTreeMap<String, StructFields>) -> BTreeSet<String> {
    let mut signed: BTreeSet<String> = structs
        .iter()
        .filter(|(_, fields)| fields.has_signature)
        .map(|(name, _)| name.clone())
        .collect();
    loop {
        let grown: BTreeSet<String> = structs
            .iter()
            .filter(|(_, fields)| fields.flattened.iter().any(|inner| signed.contains(inner)))
            .map(|(name, _)| name.clone())
            .collect();
        let before = signed.len();
        signed.extend(grown);
        if signed.len() == before {
            return signed;
        }
    }
}

fn write_handlers(source: &str) -> Vec<(String, String)> {
    let mut handlers = vec![];
    let mut rest = source;
    while let Some(start) = ROUTE_MACROS.iter().filter_map(|m| rest.find(m)).min() {
        rest = &rest[start + 2..];
        let Some(fn_at) = rest.find("fn ") else {
            break;
        };
        let after = &rest[fn_at + 3..];
        let name: String = after
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        let body_end = after.find("\n}\n").unwrap_or(after.len());
        handlers.push((name, after[..body_end].to_string()));
    }
    handlers
}

fn signed_handlers(source: &str, signed: &BTreeSet<String>) -> Vec<String> {
    write_handlers(source)
        .into_iter()
        .filter(|(_, handler)| {
            let params = &handler[..handler.find('{').unwrap_or(handler.len())];
            params.split("web::Json<").skip(1).any(|body_type| {
                let inner = &body_type[..body_type.find('>').unwrap_or(body_type.len())];
                signed.contains(&last_segment(inner))
            })
        })
        .map(|(name, _)| name)
        .collect()
}

fn swept_handlers(root: &Path) -> BTreeSet<String> {
    let path = root.join(SWEEP_TABLE);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("reading {}: {e}", path.display()));
    let table: serde_json::Value = serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("{} is not JSON: {e}", path.display()));
    table
        .as_array()
        .unwrap_or_else(|| panic!("{} must be a list of sweeps", path.display()))
        .iter()
        .flat_map(|sweep| sweep["covers"].as_array().cloned().unwrap_or_default())
        .filter_map(|handler| handler.as_str().map(str::to_string))
        .collect()
}

fn sources(root: &Path) -> Vec<String> {
    rust_files(&root.join("src"))
        .iter()
        .map(|path| {
            let source = std::fs::read_to_string(path).unwrap();
            source[..source.find("#[cfg(test)]").unwrap_or(source.len())].to_string()
        })
        .collect()
}

fn scanned_signed_handlers(sources: &[String]) -> BTreeSet<String> {
    let structs: BTreeMap<String, StructFields> = sources
        .iter()
        .flat_map(|source| parse_structs(source))
        .collect();
    let signed = signed_types(&structs);
    let handlers: BTreeSet<String> = sources
        .iter()
        .flat_map(|source| signed_handlers(source, &signed))
        .collect();
    assert!(
        handlers.contains("vault_store") && handlers.contains("store_write_credential"),
        "the scan stopped finding known signed routes: {handlers:?}"
    );
    handlers
        .into_iter()
        .filter(|handler| !SWITCHED_OFF_HANDLERS.contains(&handler.as_str()))
        .collect()
}

#[test]
fn switched_off_routes_stay_unregistered() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let routes = std::fs::read_to_string(root.join("src/api/routes.rs")).unwrap();
    let sources = sources(root);
    for handler in SWITCHED_OFF_HANDLERS {
        assert!(
            sources
                .iter()
                .any(|source| source.contains(&format!("async fn {handler}("))),
            "switched-off handler {handler} no longer exists; drop it from the list"
        );
        assert!(
            !routes.contains(&format!("::{handler})")),
            "{handler} is switched off pending review; register it again only after that review"
        );
    }
}

fn table_handlers(root: &Path, table: &str) -> BTreeSet<String> {
    let path = root.join(table);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("reading {}: {e}", path.display()));
    text.split("row(")
        .skip(1)
        .filter_map(|call| {
            let quoted = call.trim_start().strip_prefix('"')?;
            Some(quoted[..quoted.find('"')?].to_string())
        })
        .collect()
}

fn assert_table_covers_signed_routes(table: &str, exemptions: &[(&str, &str)]) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let sources = sources(root);
    let handlers = scanned_signed_handlers(&sources);
    let tested = table_handlers(root, table);
    let exempt: BTreeSet<String> = exemptions
        .iter()
        .map(|(handler, _)| handler.to_string())
        .collect();
    let untested: Vec<&String> = handlers
        .iter()
        .filter(|handler| !tested.contains(*handler) && !exempt.contains(*handler))
        .collect();
    assert!(
        untested.is_empty(),
        "signed routes missing from the table in {table}: {untested:?}"
    );
    let both: Vec<&String> = tested.intersection(&exempt).collect();
    assert!(both.is_empty(), "handlers both tested and exempt: {both:?}");
    let unknown: Vec<&String> = tested
        .iter()
        .chain(&exempt)
        .filter(|handler| {
            !sources
                .iter()
                .any(|source| source.contains(&format!("async fn {handler}(")))
        })
        .collect();
    assert!(
        unknown.is_empty(),
        "the table in {table} or its exemptions name handlers that do not exist: {unknown:?}"
    );
}

#[test]
fn every_signed_route_refuses_its_quarantined_algorithm_or_has_a_stated_exemption() {
    assert_table_covers_signed_routes(QUARANTINE_TABLE, &QUARANTINE_EXEMPT_HANDLERS);
}

#[test]
fn every_signed_route_binds_its_signer_or_has_a_stated_exemption() {
    assert_table_covers_signed_routes(BINDING_TABLE, &BINDING_EXEMPT_HANDLERS);
}

#[test]
fn every_signed_route_is_swept_for_replay_or_has_a_stated_reason() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let handlers = scanned_signed_handlers(&sources(root));

    let swept = swept_handlers(root);
    let unswept: BTreeSet<String> = UNSWEPT_SIGNED_HANDLERS
        .iter()
        .map(|(handler, _)| handler.to_string())
        .collect();
    let unprotected: Vec<&String> = handlers
        .iter()
        .filter(|handler| !swept.contains(*handler) && !unswept.contains(*handler))
        .collect();
    let stale: Vec<&String> = swept
        .iter()
        .chain(&unswept)
        .filter(|handler| !handlers.contains(*handler))
        .collect();
    assert!(
        unprotected.is_empty(),
        "signed routes without a replay sweep in {SWEEP_TABLE}: {unprotected:?}"
    );
    assert!(
        stale.is_empty(),
        "{SWEEP_TABLE} or UNSWEPT_SIGNED_HANDLERS name handlers that no longer take a signed body: {stale:?}"
    );
}

fn is_registered(sources: &[String], handler: &str) -> bool {
    sources.iter().any(|source| {
        source.contains(&format!("::{handler})"))
            || source.contains(&format!(".service({handler})"))
    })
}

#[test]
fn every_registered_write_route_is_signed_or_has_a_stated_reason() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let sources = sources(root);
    let signed = scanned_signed_handlers(&sources);
    let unsigned: BTreeSet<String> = sources
        .iter()
        .flat_map(|source| write_handlers(source))
        .filter(|(name, handler)| {
            !signed.contains(name)
                && !handler.contains("enforce_acl(")
                && is_registered(&sources, name)
        })
        .map(|(name, _)| name)
        .collect();
    let stated: BTreeSet<String> = UNSIGNED_WRITE_HANDLERS
        .iter()
        .map(|(handler, _)| handler.to_string())
        .collect();
    let unstated: Vec<&String> = unsigned.difference(&stated).collect();
    let stale: Vec<&String> = stated.difference(&unsigned).collect();
    assert!(
        unstated.is_empty(),
        "registered write routes with no signed body, no ACL and no stated reason: {unstated:?}"
    );
    assert!(
        stale.is_empty(),
        "UNSIGNED_WRITE_HANDLERS names routes that are signed, behind the ACL, unregistered or gone: {stale:?}"
    );
}
