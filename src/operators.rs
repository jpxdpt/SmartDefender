//! Dedicated authenticated, multi-organisation operator interface for the loopback lab.
//! A credential selects one organisation and one role; client input never selects a DB.
use crate::{
    investigation_history::History,
    journal::Journal,
    workflow::{Transition, Workflow},
};
use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, Query, Request, State},
    http::{StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    io::Read,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};
use subtle::ConstantTimeEq;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Viewer,
    Analyst,
    Approver,
    Responder,
}
impl Role {
    fn request(self) -> bool {
        self == Self::Analyst
    }
    fn advance(self, transition: Transition) -> bool {
        matches!(
            (self, transition),
            (Self::Approver, Transition::Approve)
                | (Self::Responder, Transition::Simulate | Transition::Rollback)
        )
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    operators: Vec<Record>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    id: String,
    organization: String,
    role: Role,
    token_sha256: String,
}
#[derive(Clone)]
struct Operator {
    id: String,
    organization: String,
    role: Role,
    db: Arc<PathBuf>,
}
struct Credential {
    digest: [u8; 32],
    operator: Operator,
}
#[derive(Clone)]
struct App {
    credentials: Arc<Vec<Credential>>,
    host: Arc<String>,
    gate: Arc<tokio::sync::Semaphore>,
    local_model: Option<Arc<LocalModel>>,
}
struct LocalModel {
    model: String,
    port: u16,
    gate: Arc<tokio::sync::Semaphore>,
}

fn slug(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 32
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
fn digest(value: &str) -> Result<[u8; 32], String> {
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("SHA256 inválido".into());
    }
    let mut result = [0u8; 32];
    for (i, b) in result.iter_mut().enumerate() {
        *b = u8::from_str_radix(&value[2 * i..2 * i + 2], 16).map_err(|_| "SHA256 inválido")?;
    }
    Ok(result)
}
fn load_credentials(
    root: &Path,
    config: &Path,
) -> Result<Vec<Credential>, Box<dyn std::error::Error>> {
    let meta = root.symlink_metadata()?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err("raiz de organizações deve ser pasta real".into());
    }
    let root = root.canonicalize()?;
    let mut bytes = Vec::new();
    std::fs::File::open(config)?
        .take(262_145)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 262_144 {
        return Err("configuração demasiado grande".into());
    }
    let config: Config = serde_json::from_slice(&bytes)?;
    if config.operators.is_empty() || config.operators.len() > 128 {
        return Err("configuração de operadores fora do limite".into());
    }
    let (mut ids, mut hashes) = (HashSet::new(), HashSet::new());
    let mut paths: HashMap<String, Arc<PathBuf>> = HashMap::new();
    #[cfg(unix)]
    let mut files = HashSet::new();
    let mut credentials = Vec::new();
    for r in config.operators {
        if !slug(&r.id) || !slug(&r.organization) || !ids.insert(r.id.clone()) {
            return Err("ID/organização inválido ou identidade duplicada".into());
        }
        let d = digest(&r.token_sha256)?;
        if !hashes.insert(d) {
            return Err("credencial de operador duplicada".into());
        }
        let db = if let Some(db) = paths.get(&r.organization) {
            db.clone()
        } else {
            let path = root.join(format!("{}.db", r.organization));
            let m = path.symlink_metadata()?;
            if !m.is_file() || m.file_type().is_symlink() || path.canonicalize()? != path {
                return Err("journal de organização não é ficheiro regular na raiz".into());
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if !files.insert((m.dev(), m.ino())) {
                    return Err("organizações partilham o mesmo ficheiro".into());
                }
            }
            Journal::open_read_only(&path)?.overview()?;
            let db = Arc::new(path);
            paths.insert(r.organization.clone(), db.clone());
            db
        };
        credentials.push(Credential {
            digest: d,
            operator: Operator {
                id: r.id,
                organization: r.organization,
                role: r.role,
                db,
            },
        });
    }
    // Only initialise workflow tables after all credentials and destinations validate.
    for db in paths.values() {
        Workflow::open(db)?;
        History::open(db)?;
    }
    Ok(credentials)
}
async fn auth(State(state): State<App>, mut request: Request, next: Next) -> Response {
    let token = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    let Some(token) = token.filter(|t| t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit()))
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let d: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    let mut matched = None;
    for c in state.credentials.iter() {
        if bool::from(d.ct_eq(&c.digest)) {
            matched = Some(c.operator.clone());
        }
    }
    let Some(operator) = matched else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(permit) = state.gate.clone().try_acquire_owned() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    request.extensions_mut().insert(operator);
    let response = next.run(request).await;
    drop(permit);
    response
}
async fn guard(State(state): State<App>, request: Request, next: Next) -> Response {
    if request
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        != Some(state.host.as_str())
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let mut response = next.run(request).await;
    let h = response.headers_mut();
    h.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    h.insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    h.insert(header::CONTENT_SECURITY_POLICY,"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'".parse().unwrap());
    response
}
async fn session(
    State(state): State<App>,
    Extension(op): Extension<Operator>,
) -> Json<serde_json::Value> {
    let model = if op.role == Role::Analyst {
        state.local_model.as_ref().map(|m| m.model.as_str())
    } else {
        None
    };
    Json(
        serde_json::json!({"id":op.id,"organization":op.organization,"role":op.role,"mode":"operator_lab","version":env!("CARGO_PKG_VERSION"),"local_ai_model":model}),
    )
}
async fn overview(Extension(op): Extension<Operator>) -> Response {
    match tokio::task::spawn_blocking(move || {
        Journal::open_read_only(&op.db)
            .and_then(|j| j.overview())
            .map_err(|_| ())
    })
    .await
    {
        Ok(Ok(value)) => Json(value).into_response(),
        _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}
async fn capacity(Extension(op): Extension<Operator>) -> Response {
    let organization = op.organization.clone();
    match tokio::task::spawn_blocking(move || {
        Journal::open_read_only(&op.db)
            .and_then(|j| j.capacity())
            .map_err(|_| ())
    })
    .await
    {
        Ok(Ok(value)) => {
            Json(serde_json::json!({"organization":organization,"capacity":value})).into_response()
        }
        _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}
async fn telemetry(Extension(op): Extension<Operator>) -> Response {
    match tokio::task::spawn_blocking(move || {
        Journal::open_read_only(&op.db)
            .and_then(|j| j.telemetry())
            .map_err(|_| ())
    })
    .await
    {
        Ok(Ok(value)) => Json(value).into_response(),
        _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AlertRequest {
    alert_id: String,
}
fn valid_alert(id: &str) -> bool {
    !id.is_empty() && id.len() <= 4096
}
async fn investigate(
    Extension(op): Extension<Operator>,
    Query(input): Query<AlertRequest>,
) -> Response {
    if !valid_alert(&input.alert_id) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let result=tokio::task::spawn_blocking(move||->Result<serde_json::Value,()>{
        let journal=Journal::open_read_only(&op.db).map_err(|_|())?;
        let alert=journal.get_alert(&input.alert_id).map_err(|_|())?;
        let evidence=journal.evidence_for_alert(&alert).map_err(|_|())?;
        let proposal=crate::investigator::demo_proposal(&alert).map_err(|_|())?;
        Ok(serde_json::json!({"investigation_mode":"deterministic_demo_not_ai","alert":alert,"evidence":evidence,"evaluation":proposal}))
    }).await;
    match result {
        Ok(Ok(value)) => Json(value).into_response(),
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}
/// Explicit, analyst-only inference. The request never controls the model,
/// destination, organisation, or evidence. No workflow mutation occurs.
async fn investigate_ai(
    State(state): State<App>,
    Extension(op): Extension<Operator>,
    Json(input): Json<AlertRequest>,
) -> Response {
    if op.role != Role::Analyst {
        return StatusCode::FORBIDDEN.into_response();
    }
    if !valid_alert(&input.alert_id) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(model) = state.local_model else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let Ok(permit) = model.gate.clone().try_acquire_owned() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    let result=tokio::task::spawn_blocking(move||->Result<serde_json::Value,StatusCode>{
        // Keep the inference permit in the blocking task even if the request
        // is cancelled. Close the read-only journal before calling the model.
        let _permit=permit;
        let (alert,evidence)={
            let journal=Journal::open_read_only(&op.db).map_err(|_|StatusCode::SERVICE_UNAVAILABLE)?;
            let alert=journal.get_alert(&input.alert_id).map_err(|_|StatusCode::NOT_FOUND)?;
            let evidence=journal.evidence_for_alert(&alert).map_err(|_|StatusCode::UNPROCESSABLE_ENTITY)?;
            (alert,evidence)
        };
        History::view(&op.db).and_then(|h|h.check_capacity(&op.organization,&input.alert_id)).map_err(|_|StatusCode::SERVICE_UNAVAILABLE)?;
        let result=crate::investigator::local_structured(&alert,&evidence,&model.model,model.port).map_err(|_|StatusCode::BAD_GATEWAY)?;
        // Never present a fresh model result until its scoped audit record commits.
        let record=History::open(&op.db).and_then(|mut h|h.append(&op.organization,&op.id,&input.alert_id,&result)).map_err(|_|StatusCode::SERVICE_UNAVAILABLE)?;
        let mut output=record.entry.result;
        output["audit"]=serde_json::json!({"seq":record.entry.seq,"actor":record.entry.actor,"timestamp":record.entry.timestamp,"record_hash":record.record_hash});
        Ok(output)
    }).await;
    match result {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err(status)) => status.into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}
async fn ai_history(
    Extension(op): Extension<Operator>,
    Query(input): Query<AlertRequest>,
) -> Response {
    if !valid_alert(&input.alert_id) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let result = tokio::task::spawn_blocking(
        move || -> Result<crate::investigation_history::HistoryPage, StatusCode> {
            // Existence checked in the caller's own journal before any history lookup.
            Journal::open_read_only(&op.db)
                .and_then(|j| j.get_alert(&input.alert_id))
                .map_err(|_| StatusCode::NOT_FOUND)?;
            History::view(&op.db)
                .and_then(|h| h.history(&op.organization, &input.alert_id))
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
        },
    )
    .await;
    match result {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err(status)) => status.into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}
async fn plan(Extension(op): Extension<Operator>, Query(input): Query<AlertRequest>) -> Response {
    if !valid_alert(&input.alert_id) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let result = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, ()> {
        let workflow = Workflow::view(&op.db).map_err(|_| ())?;
        let Some(plan) = workflow.plan_for_alert(&input.alert_id).map_err(|_| ())? else {
            return Ok(serde_json::json!({"plan":null,"audit":[]}));
        };
        let audit = workflow.audit_for_plan(&plan.id).map_err(|_| ())?;
        Ok(serde_json::json!({"plan":plan,"audit":audit}))
    })
    .await;
    match result {
        Ok(Ok(value)) => Json(value).into_response(),
        _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}
async fn request_plan(
    Extension(op): Extension<Operator>,
    Json(input): Json<AlertRequest>,
) -> Response {
    if !op.role.request() {
        return StatusCode::FORBIDDEN.into_response();
    }
    if !valid_alert(&input.alert_id) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let result = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, ()> {
        let mut workflow = Workflow::open(&op.db).map_err(|_| ())?;
        let plan = workflow
            .request_as(&input.alert_id, &op.id)
            .map_err(|_| ())?;
        let audit = workflow.audit_for_plan(&plan.id).map_err(|_| ())?;
        Ok(serde_json::json!({"plan":plan,"audit":audit}))
    })
    .await;
    match result {
        Ok(Ok(value)) => Json(value).into_response(),
        _ => StatusCode::UNPROCESSABLE_ENTITY.into_response(),
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdvanceRequest {
    id: String,
    revision: i64,
    transition: Transition,
}
async fn advance(
    Extension(op): Extension<Operator>,
    Json(input): Json<AdvanceRequest>,
) -> Response {
    if !op.role.advance(input.transition) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if input.id.is_empty() || input.id.len() > 4104 || input.revision < 0 {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let result = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, ()> {
        let mut workflow = Workflow::open(&op.db).map_err(|_| ())?;
        let plan = workflow
            .advance_as(&input.id, input.revision, input.transition, &op.id)
            .map_err(|_| ())?;
        let audit = workflow.audit_for_plan(&plan.id).map_err(|_| ())?;
        Ok(serde_json::json!({"plan":plan,"audit":audit}))
    })
    .await;
    match result {
        Ok(Ok(value)) => Json(value).into_response(),
        _ => StatusCode::CONFLICT.into_response(),
    }
}
pub fn serve(root: &Path, config: &Path, port: u16) -> Result<(), Box<dyn std::error::Error>> {
    serve_inner(root, config, port, None)
}
pub fn serve_with_local_model(
    root: &Path,
    config: &Path,
    port: u16,
    model: &str,
    model_port: u16,
) -> Result<(), Box<dyn std::error::Error>> {
    if model_port == 0
        || port == model_port
        || model.trim().is_empty()
        || model.len() > 128
        || model.chars().any(|c| c.is_control())
    {
        return Err("configuração de modelo local inválida".into());
    }
    serve_inner(
        root,
        config,
        port,
        Some(Arc::new(LocalModel {
            model: model.to_owned(),
            port: model_port,
            gate: Arc::new(tokio::sync::Semaphore::new(1)),
        })),
    )
}
fn serve_inner(
    root: &Path,
    config: &Path,
    port: u16,
    local_model: Option<Arc<LocalModel>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let credentials = Arc::new(load_credentials(root, config)?);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        let listener =
            tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))).await?;
        let host = listener.local_addr()?.to_string();
        let state = App {
            credentials,
            host: Arc::new(host.clone()),
            gate: Arc::new(tokio::sync::Semaphore::new(8)),
            local_model,
        };
        let api = Router::new()
            .route("/api/session", get(session))
            .route("/api/overview", get(overview))
            .route("/api/telemetry", get(telemetry))
            .route("/api/capacity", get(capacity))
            .route("/api/incident-demo", get(investigate))
            .route("/api/incident-ai", post(investigate_ai))
            .route("/api/incident-ai-history", get(ai_history))
            .route("/api/workflow/plan", get(plan))
            .route("/api/workflow/request", post(request_plan))
            .route("/api/workflow/advance", post(advance))
            .layer(DefaultBodyLimit::max(8192))
            .route_layer(middleware::from_fn_with_state(state.clone(), auth));
        let app = Router::new()
            .route(
                "/",
                get(|| async { Html(include_str!("ui/operators.html")) }),
            )
            .route(
                "/operators.js",
                get(|| async {
                    (
                        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                        include_str!("ui/operators.js"),
                    )
                }),
            )
            .route(
                "/style.css",
                get(|| async {
                    (
                        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
                        include_str!("ui/style.css"),
                    )
                }),
            )
            .route(
                "/operators.css",
                get(|| async {
                    (
                        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
                        include_str!("ui/operators.css"),
                    )
                }),
            )
            .merge(api)
            .layer(middleware::from_fn_with_state(state.clone(), guard))
            .with_state(state);
        eprintln!("Painel de operadores LAB: http://{host}");
        axum::serve(listener, app).await?;
        Ok(())
    })
}
