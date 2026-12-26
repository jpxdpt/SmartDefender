//! Authenticated multi-organisation **loopback laboratory** receiver.
//! Each organisation has a separate local DB and each credential binds one endpoint.
//! No admin/query route or network exposure; production mTLS/RBAC are out of scope.
use crate::{Detector, Event, Rule, journal::Journal};
use axum::{
    Extension, Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    io::Read,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};
use subtle::ConstantTimeEq;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    organizations: Vec<Org>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Org {
    id: String,
    endpoints: Vec<Enrolled>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Enrolled {
    id: String,
    token_sha256: String,
    #[serde(default)]
    cert_sha256: Option<String>,
}
#[derive(Clone)]
struct Destination {
    db: Arc<PathBuf>,
    gate: Arc<tokio::sync::Semaphore>,
}
struct Credential {
    digest: [u8; 32],
    cert_digest: Option<[u8; 32]>,
    endpoint: String,
    dest: Destination,
}
#[derive(Clone)]
struct Receiver {
    credentials: Arc<Vec<Credential>>,
    rules: Arc<Vec<Rule>>,
    host: Arc<String>,
    require_cert: bool,
}

fn decode_digest(value: &str) -> Result<[u8; 32], String> {
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("SHA256 inválido".into());
    }
    let mut bytes = [0u8; 32];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&value[2 * i..2 * i + 2], 16).map_err(|_| "SHA256 inválido")?;
    }
    Ok(bytes)
}
fn slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
fn endpoint(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= 256 && !s.chars().any(|c| c.is_control())
}
fn authenticate(headers: &HeaderMap, credentials: &[Credential]) -> Option<usize> {
    let token = headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")?;
    if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    let mut found = None;
    for (i, c) in credentials.iter().enumerate() {
        if bool::from(digest.ct_eq(&c.digest)) {
            found = Some(i);
        }
    }
    found
}
#[derive(Clone, Copy)]
struct PeerFingerprint([u8; 32]);
async fn ingest(
    State(state): State<Receiver>,
    peer: Option<Extension<PeerFingerprint>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if headers.get(header::HOST).and_then(|v| v.to_str().ok()) != Some(state.host.as_str()) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(index) = authenticate(&headers, &state.credentials) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        != Some("application/x-ndjson")
    {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    let cred = &state.credentials[index];
    if state.require_cert
        && !peer
            .zip(cred.cert_digest)
            .is_some_and(|(present, expected)| bool::from(present.0.0.ct_eq(&expected)))
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let dest = cred.dest.clone();
    let Ok(permit) = dest.gate.clone().try_acquire_owned() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    let mut received = 0;
    for line in body.split(|&v| v == b'\n') {
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        received += 1;
        if received > 256 || line.len() > crate::ingest::MAX_RECORD_BYTES {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        }
        let Ok(event) = serde_json::from_slice::<Event>(line) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        if event.validate().is_err() {
            return StatusCode::BAD_REQUEST.into_response();
        }
        if event.endpoint_id != cred.endpoint {
            return StatusCode::FORBIDDEN.into_response();
        }
    }
    if received == 0 {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let batch_sha256 = format!("{:x}", Sha256::digest(&body));
    let rules = state.rules.clone();
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        Journal::open(&dest.db)
            .and_then(|mut j| j.replay((*rules).clone(), std::io::Cursor::new(body)))
            .map(|a| a.len())
            .map_err(|_| ())
    })
    .await;
    match result {
        Ok(Ok(alerts)) => {
            Json(serde_json::json!({"submitted":received,"new_alerts":alerts,"batch_sha256":batch_sha256})).into_response()
        }
        _ => StatusCode::UNPROCESSABLE_ENTITY.into_response(),
    }
}
pub fn serve(
    root: &Path,
    config_path: &Path,
    rules: Vec<Rule>,
    port: u16,
) -> Result<(), Box<dyn std::error::Error>> {
    serve_inner(root, config_path, rules, port, None)
}
pub fn serve_tls(
    root: &Path,
    config_path: &Path,
    rules: Vec<Rule>,
    port: u16,
    cert: &Path,
    key: &Path,
    ca: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    // This laboratory deliberately uses classical ring TLS 1.3, not a PQ guarantee.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    for certificate in load_certs(ca)? {
        roots.add(certificate)?;
    }
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()?;
    use rustls::pki_types::{PrivateKeyDer, pem::PemObject};
    let key_bytes = read_pem(key)?;
    let mut keys = PrivateKeyDer::pem_slice_iter(&key_bytes);
    let server_key = keys.next().ok_or("chave TLS ausente")??;
    if keys.next().is_some() {
        return Err("ficheiro deve conter exatamente uma chave TLS".into());
    }
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(load_certs(cert)?, server_key)?;
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    tls.max_early_data_size = 0;
    serve_inner(root, config_path, rules, port, Some(Arc::new(tls)))
}
fn read_pem(path: &Path) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut b = Vec::new();
    std::fs::File::open(path)?
        .take(131_073)
        .read_to_end(&mut b)?;
    if b.len() > 131_072 {
        return Err("PEM excede limite".into());
    }
    Ok(b)
}
fn load_certs(
    path: &Path,
) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, Box<dyn std::error::Error>> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let certs = CertificateDer::pem_slice_iter(&read_pem(path)?)
        .collect::<Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        return Err("certificado ausente".into());
    }
    Ok(certs)
}
fn serve_inner(
    root: &Path,
    config_path: &Path,
    rules: Vec<Rule>,
    port: u16,
    tls: Option<Arc<rustls::ServerConfig>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let metadata = std::fs::symlink_metadata(root)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err("raiz deve ser uma pasta real existente".into());
    }
    let root = root.canonicalize()?;
    let mut config_bytes = Vec::new();
    std::fs::File::open(config_path)?
        .take(262_145)
        .read_to_end(&mut config_bytes)?;
    if config_bytes.len() > 262_144 {
        return Err("configuração demasiado grande".into());
    }
    let config: Config = serde_json::from_slice(&config_bytes)?;
    Detector::new(rules.clone())?;
    if config.organizations.is_empty() || config.organizations.len() > 8 {
        return Err("configuração de organizações inválida".into());
    }
    let mut orgs = HashSet::new();
    let mut hashes = HashSet::new();
    let mut cert_hashes = HashSet::new();
    let mut credentials = Vec::new();
    let mut destinations = Vec::new();
    // Validate all config and path choices before creating any DBs.
    for org in config.organizations {
        if !slug(&org.id)
            || !orgs.insert(org.id.clone())
            || org.endpoints.is_empty()
            || org.endpoints.len() > 64
        {
            return Err("organização ou número de endpoints inválido/duplicado".into());
        }
        let db = root.join(format!("{}.db", org.id));
        if db.exists() {
            let meta = std::fs::symlink_metadata(&db)?;
            if !meta.is_file() || meta.file_type().is_symlink() {
                return Err("destino SQLite inválido".into());
            }
        } else if std::fs::symlink_metadata(&db).is_ok() {
            return Err("atalho de DB não permitido".into());
        }
        let dest = Destination {
            db: Arc::new(db),
            gate: Arc::new(tokio::sync::Semaphore::new(1)),
        };
        let mut endpoints = HashSet::new();
        for enrolled in org.endpoints {
            let digest = decode_digest(&enrolled.token_sha256)?;
            if !endpoint(&enrolled.id)
                || !endpoints.insert(enrolled.id.clone())
                || !hashes.insert(digest)
            {
                return Err("endpoint ou credencial duplicados/inválidos".into());
            }
            let cert_digest = enrolled
                .cert_sha256
                .as_deref()
                .map(decode_digest)
                .transpose()?;
            if tls.is_some() != cert_digest.is_some()
                || cert_digest.is_some_and(|c| !cert_hashes.insert(c))
            {
                return Err(
                    "certificado por endpoint ausente, duplicado ou modo TLS incompatível".into(),
                );
            }
            credentials.push(Credential {
                digest,
                cert_digest,
                endpoint: enrolled.id,
                dest: dest.clone(),
            });
        }
        destinations.push(dest);
    }
    for d in destinations {
        Journal::open(&d.db)?.replay(rules.clone(), std::io::Cursor::new(Vec::<u8>::new()))?;
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        let listener =
            tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))).await?;
        let host = listener.local_addr()?.to_string();
        let state = Receiver {
            credentials: Arc::new(credentials),
            rules: Arc::new(rules),
            host: Arc::new(host.clone()),
            require_cert: tls.is_some(),
        };
        let app = Router::new()
            .route("/health", get(|| async { StatusCode::NO_CONTENT }))
            .route(
                "/v1/events",
                post(ingest).layer(DefaultBodyLimit::max(64 * 1024)),
            )
            .with_state(state);
        if let Some(tls) = tls {
            eprintln!("Collector multi-org mTLS LAB: https://{host} (loopback only)");
            let acceptor = tokio_rustls::TlsAcceptor::from(tls);
            let gate = Arc::new(tokio::sync::Semaphore::new(32));
            loop {
                let (stream, _) = listener.accept().await?;
                let Ok(permit) = gate.clone().try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let acceptor = acceptor.clone();
                let app = app.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let Ok(Ok(stream)) = tokio::time::timeout(
                        std::time::Duration::from_secs(5),
                        acceptor.accept(stream),
                    )
                    .await
                    else {
                        return;
                    };
                    let Some(cert) = stream
                        .get_ref()
                        .1
                        .peer_certificates()
                        .and_then(|c| c.first())
                    else {
                        return;
                    };
                    let fingerprint = PeerFingerprint(Sha256::digest(cert.as_ref()).into());
                    let service = hyper::service::service_fn(
                        move |mut request: hyper::Request<hyper::body::Incoming>| {
                            use tower::ServiceExt;
                            request.extensions_mut().insert(fingerprint);
                            let app = app.clone();
                            async move { app.oneshot(request.map(axum::body::Body::new)).await }
                        },
                    );
                    // Time and concurrency bounds; no plaintext fallback or upgrades.
                    let mut builder = hyper::server::conn::http1::Builder::new();
                    builder.keep_alive(false);
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_secs(20),
                        builder.serve_connection(hyper_util::rt::TokioIo::new(stream), service),
                    )
                    .await;
                });
            }
        } else {
            eprintln!("Collector multi-org LAB: http://{host} (loopback only)");
            axum::serve(listener, app).await?;
        }
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}
