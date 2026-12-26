//! Loopback lab dashboard and opt-in authenticated ingest. Not a production server.
use crate::{Detector, Event, Rule, journal::Journal};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use std::{net::SocketAddr, path::PathBuf, sync::Arc};
use subtle::ConstantTimeEq;

#[derive(Clone)]
struct AppState {
    db: Arc<PathBuf>,
    host: Arc<String>,
    lab: Option<Arc<LabIngest>>,
    review_digest: Option<[u8; 32]>,
}
async fn overview(State(state): State<AppState>) -> Response {
    match tokio::task::spawn_blocking(move || {
        Journal::open_read_only(&state.db)
            .and_then(|j| j.overview())
            .map_err(|e| e.to_string())
    })
    .await
    {
        Ok(Ok(value)) => Json(value).into_response(),
        _ => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error":"Journal indisponível"})),
        )
            .into_response(),
    }
}
#[cfg(feature = "agent")]
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct InvestigationQuery {
    alert_id: String,
}
#[cfg(feature = "agent")]
async fn investigate_demo(
    State(state): State<AppState>,
    axum::extract::Query(query): axum::extract::Query<InvestigationQuery>,
) -> Response {
    if query.alert_id.is_empty() || query.alert_id.len() > 4096 {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let result=tokio::task::spawn_blocking(move||->Result<serde_json::Value,String>{
        let journal=Journal::open_read_only(&state.db).map_err(|e|e.to_string())?;
        let alert=journal.get_alert(&query.alert_id).map_err(|e|e.to_string())?;
        let evidence=journal.evidence_for_alert(&alert).map_err(|e|e.to_string())?;
        let proposal=crate::investigator::demo_proposal(&alert)?;
        Ok(serde_json::json!({"investigation_mode":"deterministic_demo_not_ai","alert":alert,"evidence":evidence,"evaluation":proposal}))
    }).await;
    match result {
        Ok(Ok(value)) => Json(value).into_response(),
        _ => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error":"Alerta ou evidências indisponíveis"})),
        )
            .into_response(),
    }
}
#[cfg(feature = "agent")]
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SimulationRequest {
    alert_id: String,
    approve_virtual_simulation: bool,
}
#[cfg(feature = "agent")]
async fn simulate_demo(
    State(state): State<AppState>,
    Json(input): Json<SimulationRequest>,
) -> Response {
    if input.alert_id.is_empty() || input.alert_id.len() > 4096 || !input.approve_virtual_simulation
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let result =
        tokio::task::spawn_blocking(move || -> Result<crate::investigator::Simulation, String> {
            let journal = Journal::open_read_only(&state.db).map_err(|e| e.to_string())?;
            let alert = journal
                .get_alert(&input.alert_id)
                .map_err(|e| e.to_string())?;
            crate::investigator::simulate_containment(&alert, true)
        })
        .await;
    match result {
        Ok(Ok(report)) => Json(report).into_response(),
        _ => StatusCode::UNPROCESSABLE_ENTITY.into_response(),
    }
}
async fn review_enabled(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(serde_json::json!({"enabled":state.review_digest.is_some()}))
}
#[cfg(feature = "agent")]
fn operator_ok(state: &AppState, headers: &HeaderMap) -> bool {
    use sha2::{Digest, Sha256};
    let Some(expected) = state.review_digest else {
        return false;
    };
    let Some(token) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    else {
        return false;
    };
    if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    bool::from(digest.ct_eq(&expected))
}
#[cfg(feature = "agent")]
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkflowRequest {
    alert_id: String,
}
#[cfg(feature = "agent")]
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AdvanceRequest {
    id: String,
    revision: i64,
    transition: crate::workflow::Transition,
}
#[cfg(feature = "agent")]
async fn workflow_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<WorkflowRequest>,
) -> Response {
    if !operator_ok(&state, &headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let result = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, String> {
        let mut workflow = crate::workflow::Workflow::open(&state.db).map_err(|e| e.to_string())?;
        let plan = workflow
            .request(&input.alert_id)
            .map_err(|e| e.to_string())?;
        let audit = workflow
            .audit_for_plan(&plan.id)
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({"plan":plan,"audit":audit}))
    })
    .await;
    match result {
        Ok(Ok(value)) => Json(value).into_response(),
        _ => StatusCode::UNPROCESSABLE_ENTITY.into_response(),
    }
}
#[cfg(feature = "agent")]
async fn workflow_advance(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<AdvanceRequest>,
) -> Response {
    if !operator_ok(&state, &headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if input.id.len() > 4104 || input.revision < 0 {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let result = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, String> {
        let mut workflow = crate::workflow::Workflow::open(&state.db).map_err(|e| e.to_string())?;
        let plan = workflow
            .advance(&input.id, input.revision, input.transition)
            .map_err(|e| e.to_string())?;
        let audit = workflow
            .audit_for_plan(&plan.id)
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({"plan":plan,"audit":audit}))
    })
    .await;
    match result {
        Ok(Ok(value)) => Json(value).into_response(),
        _ => StatusCode::CONFLICT.into_response(),
    }
}
async fn guard(State(state): State<AppState>, request: Request, next: Next) -> Response {
    if request
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        != Some(state.host.as_str())
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let mut r = next.run(request).await;
    let h = r.headers_mut();
    h.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    h.insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    h.insert(header::CONTENT_SECURITY_POLICY,"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'".parse().unwrap());
    r
}
struct LabIngest {
    endpoint: String,
    token: String,
    rules: Vec<Rule>,
    gate: Arc<tokio::sync::Semaphore>,
}
async fn ingest(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(lab) = state.lab else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "));
    if !token.is_some_and(|t| {
        t.len() == lab.token.len() && bool::from(t.as_bytes().ct_eq(lab.token.as_bytes()))
    }) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        != Some("application/x-ndjson")
    {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    let Ok(permit) = lab.gate.clone().try_acquire_owned() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    let mut submitted = 0usize;
    for line in body.split(|&v| v == b'\n') {
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        submitted += 1;
        if submitted > 256 || line.len() > crate::ingest::MAX_RECORD_BYTES {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        }
        let Ok(event) = serde_json::from_slice::<Event>(line) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        if event.validate().is_err() {
            return StatusCode::BAD_REQUEST.into_response();
        }
        if event.endpoint_id != lab.endpoint {
            return StatusCode::FORBIDDEN.into_response();
        }
    }
    if submitted == 0 {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        Journal::open(&state.db)
            .and_then(|mut j| j.replay(lab.rules.clone(), std::io::Cursor::new(body)))
            .map(|alerts| alerts.len())
            .map_err(|_| ())
    })
    .await;
    match result {Ok(Ok(alerts))=>Json(serde_json::json!({"submitted":submitted,"new_alerts":alerts})).into_response(),_=> (StatusCode::UNPROCESSABLE_ENTITY,Json(serde_json::json!({"error":"lote rejeitado; nenhum registo do lote foi confirmado"}))).into_response()}
}
pub fn serve_lab(
    db: PathBuf,
    port: u16,
    endpoint: String,
    rules: Vec<Rule>,
) -> Result<(), Box<dyn std::error::Error>> {
    let token = std::env::var("DEFENDER_LAB_TOKEN").map_err(
        |_| "define DEFENDER_LAB_TOKEN (64 caracteres hex aleatórios) para o laboratório",
    )?;
    if token.len() != 64
        || !token.bytes().all(|b| b.is_ascii_hexdigit())
        || endpoint.trim().is_empty()
        || endpoint.len() > 256
        || endpoint.chars().any(|c| c.is_control())
    {
        return Err("token ou endpoint inválido".into());
    }
    Detector::new(rules.clone())?;
    let mut journal = Journal::open(&db)?;
    journal.replay(rules.clone(), std::io::Cursor::new(Vec::<u8>::new()))?;
    serve_inner(
        db,
        port,
        Some(Arc::new(LabIngest {
            endpoint,
            token,
            rules,
            gate: Arc::new(tokio::sync::Semaphore::new(1)),
        })),
        None,
    )
}
pub fn serve(db: PathBuf, port: u16) -> Result<(), Box<dyn std::error::Error>> {
    serve_inner(db, port, None, None)
}
#[cfg(feature = "agent")]
pub fn serve_review_lab(db: PathBuf, port: u16) -> Result<(), Box<dyn std::error::Error>> {
    use sha2::{Digest, Sha256};
    let token =
        std::env::var("DEFENDER_OPERATOR_TOKEN").map_err(|_| "define DEFENDER_OPERATOR_TOKEN")?;
    if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("token de operador inválido".into());
    }
    crate::workflow::Workflow::open(&db)?;
    serve_inner(
        db,
        port,
        None,
        Some(Sha256::digest(token.as_bytes()).into()),
    )
}
fn serve_inner(
    db: PathBuf,
    port: u16,
    lab: Option<Arc<LabIngest>>,
    review_digest: Option<[u8; 32]>,
) -> Result<(), Box<dyn std::error::Error>> {
    if !db.is_file() {
        return Err("journal não encontrado".into());
    }
    Journal::open_read_only(&db)?.overview()?;
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        let listener = tokio::net::TcpListener::bind(addr).await?;
        let host = listener.local_addr()?.to_string();
        let state = AppState {
            db: Arc::new(db),
            host: Arc::new(host.clone()),
            lab,
            review_digest,
        };
        let app = Router::new()
            .route("/", get(|| async { Html(include_str!("ui/index.html")) }))
            .route(
                "/app.js",
                get(|| async {
                    (
                        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                        include_str!("ui/app.js"),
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
            .route("/api/overview", get(overview))
            .route("/api/review-enabled", get(review_enabled))
            .route(
                "/api/lab/events",
                post(ingest).layer(DefaultBodyLimit::max(64 * 1024)),
            );
        #[cfg(feature = "agent")]
        let app = app
            .route("/api/incident-demo", get(investigate_demo))
            .route(
                "/api/simulate-demo",
                post(simulate_demo).layer(DefaultBodyLimit::max(8192)),
            )
            .route(
                "/api/workflow/request",
                post(workflow_request).layer(DefaultBodyLimit::max(8192)),
            )
            .route(
                "/api/workflow/advance",
                post(workflow_advance).layer(DefaultBodyLimit::max(8192)),
            );
        let app = app
            .layer(middleware::from_fn_with_state(state.clone(), guard))
            .with_state(state);
        eprintln!("Dashboard de observação: http://{host} (Ctrl+C para sair)");
        axum::serve(listener, app).await?;
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}
