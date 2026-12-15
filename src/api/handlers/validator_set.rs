use crate::api::errors::{ApiError, ApiResponse, ApiResult};
use crate::api::handlers::channels::{channel_id_from_req, get_channel_store};
use crate::api::handlers::identity::commit_ledger_op;
use crate::app_state::AppState;
use crate::consensus::set_change::{
    chain_id, changes_enabled_on, check_change, known_epochs, SignedValidatorSetChange,
};
use crate::storage::traits::TxPayload;
use actix_web::{get, post, web, HttpRequest, HttpResponse};

#[post("/validator-set/changes")]
pub async fn submit_validator_set_change(
    state: web::Data<AppState>,
    body: web::Json<SignedValidatorSetChange>,
    req: HttpRequest,
) -> ApiResult<HttpResponse> {
    let trace_id = uuid::Uuid::new_v4().to_string();
    let channel = channel_id_from_req(&req);
    let store = get_channel_store(&state, channel)?;
    let chain = chain_id(store.as_ref()).map_err(|reason| ApiError::InternalError { reason })?;
    if !changes_enabled_on(&chain) {
        return Err(ApiError::Conflict {
            reason:
                "validator set changes are switched off on this chain until the activation release"
                    .to_string(),
        });
    }
    let next_height = store
        .get_latest_height()
        .map_err(|e| ApiError::InternalError {
            reason: format!("reading the local tip: {e}"),
        })?
        + 1;
    let signed = body.into_inner();
    check_change(store.as_ref(), &signed, next_height).map_err(|reason| {
        ApiError::ValidationError {
            field: "validator_set_change".to_string(),
            reason,
        }
    })?;
    let epoch = signed.change.epoch;
    commit_ledger_op(
        &state,
        store.as_ref(),
        channel,
        "validator-set",
        TxPayload::ChangeValidatorSet(signed),
    )
    .await?;
    Ok(HttpResponse::Ok().json(ApiResponse::success(
        serde_json::json!({ "epoch": epoch, "status": "recorded" }),
        trace_id,
    )))
}

#[get("/validator-set")]
pub async fn get_validator_set(
    state: web::Data<AppState>,
    req: HttpRequest,
) -> ApiResult<HttpResponse> {
    let trace_id = uuid::Uuid::new_v4().to_string();
    let store = get_channel_store(&state, channel_id_from_req(&req))?;
    let epochs =
        known_epochs(store.as_ref()).map_err(|reason| ApiError::NotFound { resource: reason })?;
    let chain = chain_id(store.as_ref()).map_err(|reason| ApiError::InternalError { reason })?;
    let listing: Vec<_> = epochs
        .into_iter()
        .map(|(number, epoch)| serde_json::json!({ "epoch": number, "set": epoch }))
        .collect();
    Ok(HttpResponse::Ok().json(ApiResponse::success(
        serde_json::json!({
            "chain_id": chain,
            "changes_enabled": changes_enabled_on(&chain),
            "epochs": listing,
        }),
        trace_id,
    )))
}
