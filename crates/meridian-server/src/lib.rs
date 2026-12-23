use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use meridian_core::{
    CaptureHoldRequest, CreateAccountRequest, CreateCurrencyRequest, DeliveryStatus,
    ExternalStatementLine, LedgerError, PostEntryRequest, RegisterWebhookRequest,
    ReverseEntryRequest, VoidHoldRequest, check_webhook_target, validate_webhook_url,
    verify_audit_chain,
};
use meridian_engine::{Reconciler, WebhookDispatcher};
use meridian_storage::{Page, PageRequest, SqliteLedgerStore};
use serde::{Deserialize, Serialize};

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<SqliteLedgerStore>,
    pub reconciler: Arc<Reconciler>,
    pub dispatcher: Arc<WebhookDispatcher>,
}

#[derive(Clone, Default)]
pub struct ServerConfig {
    /// When set, every `/v1` request must carry `Authorization: Bearer <token>`.
    pub auth_token: Option<String>,
    /// Accept webhook URLs that point to loopback, private or link-local addresses.
    pub allow_internal_webhooks: bool,
}

impl ServerConfig {
    /// Refuses to serve without a token on anything but loopback.
    pub fn check_bind(&self, addrs: &[SocketAddr]) -> Result<(), LedgerError> {
        match addrs.iter().find(|a| !a.ip().is_loopback()) {
            Some(addr) if self.auth_token.is_none() => Err(LedgerError::InvalidInput(format!(
                "binding to non-loopback address {addr} requires an auth token"
            ))),
            _ => Ok(()),
        }
    }
}

pub fn build_router(state: AppState) -> Router {
    build_router_with_config(state, ServerConfig::default())
}

pub fn build_router_with_config(state: AppState, config: ServerConfig) -> Router {
    let ServerConfig {
        auth_token,
        allow_internal_webhooks,
    } = config;
    let api = Router::new()
        .route("/v1/currencies", post(create_currency).get(list_currencies))
        .route("/v1/accounts", post(create_account).get(list_accounts))
        .route("/v1/accounts/{id}", get(get_account))
        .route("/v1/accounts/{id}/freeze", post(freeze_account))
        .route("/v1/accounts/{id}/unfreeze", post(unfreeze_account))
        .route("/v1/accounts/{id}/postings", get(list_account_postings))
        .route("/v1/entries", post(post_entry))
        .route("/v1/entries/{id}", get(get_entry))
        .route("/v1/entries/{id}/reverse", post(reverse_entry))
        .route("/v1/holds", get(list_open_holds))
        .route("/v1/holds/{id}/capture", post(capture_hold))
        .route("/v1/holds/{id}/void", post(void_hold))
        .route("/v1/trial-balance", get(get_trial_balance))
        .route("/v1/audit", get(list_audit))
        .route("/v1/audit/verify", get(verify_audit))
        .route(
            "/v1/webhooks",
            post(move |state, body| register_webhook(state, body, allow_internal_webhooks))
                .get(list_webhooks),
        )
        .route("/v1/webhooks/{id}/disable", post(disable_webhook))
        .route("/v1/webhooks/{id}/enable", post(enable_webhook))
        .route("/v1/webhooks/deliveries", get(list_deliveries))
        .route("/v1/webhooks/deliveries/{id}/replay", post(replay_delivery))
        .route("/v1/reconcile", post(reconcile))
        .route("/v1/reconcile/external", post(reconcile_external))
        .with_state(state);
    let api = match auth_token {
        Some(token) => api.route_layer(middleware::from_fn_with_state(
            Arc::<str>::from(token),
            require_bearer_token,
        )),
        None => api,
    };
    api.route("/health", get(health))
}

async fn require_bearer_token(State(token): State<Arc<str>>, req: Request, next: Next) -> Response {
    let authorized = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .is_some_and(|(scheme, given)| {
            scheme.eq_ignore_ascii_case("bearer")
                && constant_time_eq(given.trim().as_bytes(), token.as_bytes())
        });
    if authorized {
        return next.run(req).await;
    }
    let body = ErrorEnvelope {
        error: ErrorBody {
            code: "unauthorized",
            message: "missing or invalid bearer token".to_string(),
        },
    };
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Bearer")],
        Json(body),
    )
        .into_response()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[derive(Debug)]
struct ApiError(LedgerError);

impl From<LedgerError> for ApiError {
    fn from(err: LedgerError) -> Self {
        Self(err)
    }
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    code: &'a str,
    message: String,
}

#[derive(Serialize)]
struct ErrorEnvelope<'a> {
    error: ErrorBody<'a>,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = match &self.0 {
            LedgerError::InvalidInput(_)
            | LedgerError::CurrencyMismatch { .. }
            | LedgerError::UnbalancedEntry { .. }
            | LedgerError::InvalidCaptureAmount { .. } => StatusCode::BAD_REQUEST,
            LedgerError::CurrencyNotFound(_)
            | LedgerError::AccountNotFound(_)
            | LedgerError::EntryNotFound(_)
            | LedgerError::WebhookNotFound(_)
            | LedgerError::DeliveryNotFound(_) => StatusCode::NOT_FOUND,
            LedgerError::DuplicateAccountCode(_)
            | LedgerError::VersionConflict { .. }
            | LedgerError::IdempotencyConflict { .. }
            | LedgerError::AlreadyReversed(_)
            | LedgerError::InvalidHoldState { .. }
            | LedgerError::HoldExpired { .. }
            | LedgerError::InvalidDeliveryState { .. } => StatusCode::CONFLICT,
            LedgerError::AccountFrozen(_)
            | LedgerError::InsufficientFunds { .. }
            | LedgerError::BalanceLimitExceeded { .. } => StatusCode::UNPROCESSABLE_ENTITY,
            LedgerError::SerializationFailure(_) | LedgerError::FaultInjected(_) => {
                StatusCode::SERVICE_UNAVAILABLE
            }
            LedgerError::Storage(_) | LedgerError::ArithmeticOverflow => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        };
        let body = ErrorEnvelope {
            error: ErrorBody {
                code: self.0.code(),
                message: self.0.to_string(),
            },
        };
        (status, Json(body)).into_response()
    }
}

/// A list as a bare JSON array. When more items follow, `X-Next-Cursor` holds the `after` value
/// that continues it.
fn page_response<T: Serialize>(page: Page<T>) -> Result<Response, ApiError> {
    let mut resp = Json(page.items).into_response();
    if let Some(next) = page.next {
        let value = HeaderValue::from_str(&next)
            .map_err(|e| LedgerError::Storage(format!("invalid page cursor: {e}")))?;
        resp.headers_mut().insert("X-Next-Cursor", value);
    }
    Ok(resp)
}

async fn health() -> impl IntoResponse {
    Json(serde_json::json!({ "status": "ok" }))
}

async fn create_currency(
    State(state): State<AppState>,
    Json(req): Json<CreateCurrencyRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let curr = state.store.create_currency(&req)?;
    Ok((StatusCode::CREATED, Json(curr)))
}

async fn list_currencies(
    State(state): State<AppState>,
    Query(page): Query<PageRequest>,
) -> Result<Response, ApiError> {
    page_response(state.store.currencies_page(&page)?)
}

async fn create_account(
    State(state): State<AppState>,
    Json(req): Json<CreateAccountRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let acct = state.store.create_account(&req)?;
    Ok((StatusCode::CREATED, Json(acct)))
}

async fn list_accounts(
    State(state): State<AppState>,
    Query(page): Query<PageRequest>,
) -> Result<Response, ApiError> {
    page_response(state.store.accounts_page(&page)?)
}

async fn get_account(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let acct = state.store.get_account(&id)?;
    Ok(Json(acct))
}

async fn freeze_account(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let acct = state.store.set_account_frozen(&id, true, "api")?;
    Ok(Json(acct))
}

async fn unfreeze_account(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let acct = state.store.set_account_frozen(&id, false, "api")?;
    Ok(Json(acct))
}

async fn list_account_postings(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(page): Query<PageRequest>,
) -> Result<Response, ApiError> {
    page_response(state.store.account_postings_page(&id, &page)?)
}

fn header_idempotency_key(headers: &HeaderMap) -> Option<String> {
    headers
        .get("Idempotency-Key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

async fn post_entry(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut req): Json<PostEntryRequest>,
) -> Result<Response, ApiError> {
    if req.idempotency_key.trim().is_empty()
        && let Some(hk) = header_idempotency_key(&headers)
    {
        req.idempotency_key = hk;
    }
    let result = state.store.post_entry(&req)?;
    let status = if result.idempotent_replay {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    let mut resp = (status, Json(&result)).into_response();
    if result.idempotent_replay {
        resp.headers_mut()
            .insert("X-Idempotent-Replay", HeaderValue::from_static("true"));
    }
    Ok(resp)
}

async fn get_entry(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let entry = state.store.get_entry(&id)?;
    Ok(Json(entry))
}

#[derive(Deserialize)]
struct ReverseBody {
    #[serde(default)]
    idempotency_key: String,
    reason: String,
    #[serde(default = "default_api_actor")]
    actor: String,
    #[serde(default)]
    expected_versions: std::collections::BTreeMap<String, u64>,
}

fn default_api_actor() -> String {
    "api".to_string()
}

async fn reverse_entry(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<ReverseBody>,
) -> Result<Response, ApiError> {
    let key = if body.idempotency_key.trim().is_empty() {
        header_idempotency_key(&headers).unwrap_or_default()
    } else {
        body.idempotency_key
    };
    let req = ReverseEntryRequest {
        idempotency_key: key,
        entry_id: id,
        reason: body.reason,
        actor: body.actor,
        expected_versions: body.expected_versions,
    };
    let result = state.store.reverse_entry(&req)?;
    let status = if result.idempotent_replay {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    let mut resp = (status, Json(&result)).into_response();
    if result.idempotent_replay {
        resp.headers_mut()
            .insert("X-Idempotent-Replay", HeaderValue::from_static("true"));
    }
    Ok(resp)
}

async fn list_open_holds(
    State(state): State<AppState>,
    Query(page): Query<PageRequest>,
) -> Result<Response, ApiError> {
    page_response(state.store.open_holds_page(&page)?)
}

#[derive(Deserialize)]
struct CaptureBody {
    #[serde(default)]
    idempotency_key: String,
    #[serde(default)]
    capture_amount: Option<i64>,
    #[serde(default = "default_api_actor")]
    actor: String,
    #[serde(default)]
    expected_versions: std::collections::BTreeMap<String, u64>,
}

async fn capture_hold(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<CaptureBody>,
) -> Result<Response, ApiError> {
    let key = if body.idempotency_key.trim().is_empty() {
        header_idempotency_key(&headers).unwrap_or_default()
    } else {
        body.idempotency_key
    };
    let req = CaptureHoldRequest {
        idempotency_key: key,
        hold_entry_id: id,
        capture_amount: body.capture_amount,
        actor: body.actor,
        expected_versions: body.expected_versions,
    };
    let result = state.store.capture_hold(&req)?;
    let status = if result.idempotent_replay {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    let mut resp = (status, Json(&result)).into_response();
    if result.idempotent_replay {
        resp.headers_mut()
            .insert("X-Idempotent-Replay", HeaderValue::from_static("true"));
    }
    Ok(resp)
}

#[derive(Deserialize)]
struct VoidBody {
    #[serde(default)]
    idempotency_key: String,
    reason: String,
    #[serde(default = "default_api_actor")]
    actor: String,
    #[serde(default)]
    expected_versions: std::collections::BTreeMap<String, u64>,
}

async fn void_hold(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<VoidBody>,
) -> Result<Response, ApiError> {
    let key = if body.idempotency_key.trim().is_empty() {
        header_idempotency_key(&headers).unwrap_or_default()
    } else {
        body.idempotency_key
    };
    let req = VoidHoldRequest {
        idempotency_key: key,
        hold_entry_id: id,
        reason: body.reason,
        actor: body.actor,
        expected_versions: body.expected_versions,
    };
    let result = state.store.void_hold(&req)?;
    let status = if result.idempotent_replay {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    let mut resp = (status, Json(&result)).into_response();
    if result.idempotent_replay {
        resp.headers_mut()
            .insert("X-Idempotent-Replay", HeaderValue::from_static("true"));
    }
    Ok(resp)
}

async fn get_trial_balance(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let report = state.reconciler.reconcile_internal(false)?;
    Ok(Json(report.trial_balance))
}

async fn list_audit(
    State(state): State<AppState>,
    Query(page): Query<PageRequest>,
) -> Result<Response, ApiError> {
    page_response(state.store.audit_records_page(&page)?)
}

async fn verify_audit(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let records = state.store.list_audit_records()?;
    let res = verify_audit_chain(&records);
    Ok(Json(res))
}

async fn register_webhook(
    State(state): State<AppState>,
    Json(req): Json<RegisterWebhookRequest>,
    allow_internal: bool,
) -> Result<impl IntoResponse, ApiError> {
    if !allow_internal {
        check_webhook_target(&validate_webhook_url(req.url.trim())?)?;
    }
    let ep = state.store.register_webhook(&req)?;
    Ok((StatusCode::CREATED, Json(ep)))
}

async fn list_webhooks(
    State(state): State<AppState>,
    Query(page): Query<PageRequest>,
) -> Result<Response, ApiError> {
    page_response(state.store.webhooks_page(&page)?)
}

async fn disable_webhook(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let ep = state.store.set_webhook_active(&id, false, "api")?;
    Ok(Json(ep))
}

async fn enable_webhook(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let ep = state.store.set_webhook_active(&id, true, "api")?;
    Ok(Json(ep))
}

#[derive(Deserialize)]
struct DeliveryQuery {
    status: Option<String>,
}

async fn list_deliveries(
    State(state): State<AppState>,
    Query(query): Query<DeliveryQuery>,
    Query(page): Query<PageRequest>,
) -> Result<Response, ApiError> {
    let filter = query
        .status
        .as_deref()
        .map(DeliveryStatus::parse)
        .transpose()?;
    page_response(state.store.deliveries_page(filter, &page)?)
}

async fn replay_delivery(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let dlv = state.store.replay_dead_letter(&id)?;
    Ok(Json(dlv))
}

#[derive(Deserialize, Default)]
struct ReconcileBody {
    #[serde(default = "default_true")]
    auto_reclaim_leases: bool,
}

fn default_true() -> bool {
    true
}

async fn reconcile(
    State(state): State<AppState>,
    body: Option<Json<ReconcileBody>>,
) -> Result<impl IntoResponse, ApiError> {
    let reclaim = body.map(|b| b.auto_reclaim_leases).unwrap_or(true);
    let report = state.reconciler.reconcile_internal(reclaim)?;
    Ok(Json(report))
}

#[derive(Deserialize)]
struct ExternalReconcileBody {
    account_id: String,
    lines: Vec<ExternalStatementLine>,
}

async fn reconcile_external(
    State(state): State<AppState>,
    Json(body): Json<ExternalReconcileBody>,
) -> Result<impl IntoResponse, ApiError> {
    let report = state
        .reconciler
        .reconcile_external_statement(&body.account_id, &body.lines)?;
    Ok(Json(report))
}
