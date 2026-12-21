//! The HTTP API.

use crate::{
    config::Config,
    inbound,
    message::{self, Invalid, Request, hex},
    store::{Store, Submission},
    told_to_stop,
};
use axum::{
    Json, Router,
    body::Body,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use http_body_util::BodyExt;
use hyper::server::conn::http1;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{pin::pin, sync::Arc, time::Duration};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
    task::JoinSet,
    time::timeout,
};
use tracing::{error, info, warn};

const MAX_CONNECTIONS: usize = 1000;
/// For the headers of a request, and between requests.
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const BODY_TIMEOUT: Duration = Duration::from_secs(60);
/// No connection lasts longer, whatever it is used for.
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(10 * 60);

pub struct Api {
    pub config: Config,
    pub store: Arc<Store>,
}

struct Problem(StatusCode, &'static str, String);

impl IntoResponse for Problem {
    fn into_response(self) -> Response {
        let Problem(status, code, message) = self;
        let body = Json(json!({ "error": { "code": code, "message": message } }));
        let mut response = (status, body).into_response();
        if status == StatusCode::SERVICE_UNAVAILABLE {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, header::HeaderValue::from_static("60"));
        }
        response
    }
}

impl From<anyhow::Error> for Problem {
    fn from(err: anyhow::Error) -> Problem {
        error!("request failed: {err:#}");
        unavailable("the mail queue is not available")
    }
}

impl From<Invalid> for Problem {
    fn from(err: Invalid) -> Problem {
        Problem(StatusCode::UNPROCESSABLE_ENTITY, "invalid_message", err.0)
    }
}

/// Answers requests until told to stop. Clients that do nothing lose their connection, so that a
/// program that opens many cannot shut the others out.
pub async fn serve(
    listener: TcpListener,
    api: Arc<Api>,
    mut stop: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let router = router(api);
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut connections = JoinSet::new();
    loop {
        let next = async {
            let slot = slots.clone().acquire_owned().await;
            (slot, listener.accept().await)
        };
        let (slot, stream) = tokio::select! {
            (slot, accepted) = next => match accepted {
                Ok((stream, _)) => (slot, stream),
                Err(err) => {
                    warn!("cannot accept a connection: {err}");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
            },
            () = told_to_stop(&mut stop) => break,
        };
        while connections.try_join_next().is_some() {}
        let service = TowerToHyperService::new(router.clone());
        let mut stop = stop.clone();
        connections.spawn(async move {
            let connection = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_TIMEOUT)
                .serve_connection(TokioIo::new(stream), service);
            let mut connection = pin!(connection);
            let serve = async {
                tokio::select! {
                    // Errors only mean that the client went away.
                    _ = connection.as_mut() => return,
                    () = told_to_stop(&mut stop) => {}
                }
                connection.as_mut().graceful_shutdown();
                let _ = connection.await;
            };
            let _ = timeout(CONNECTION_TIMEOUT, serve).await;
            drop(slot);
        });
    }
    while connections.join_next().await.is_some() {}
    Ok(())
}

fn router(api: Arc<Api>) -> Router {
    Router::new()
        .route("/v1/messages", post(submit))
        .route("/v1/messages/{id}", get(status))
        .route("/v1/inbound/{id}", get(received))
        .route("/v1/inbound/{id}/raw", get(received_raw))
        .route(
            "/v1/inbound/{id}/attachments/{index}",
            get(received_attachment),
        )
        .route("/v1/suppressions", get(suppressions))
        .route("/v1/suppressions/{address}", delete(unsuppress))
        .route("/healthz", get(health))
        .fallback(async || not_found())
        .with_state(api)
}

async fn submit(
    State(api): State<Arc<Api>>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, Problem> {
    // Base64 adds a third. The rest is room for the other fields.
    let body_limit = api.config.limits.max_message_bytes / 3 * 4 + 256 * 1024;
    let app = match api.authenticate(&headers) {
        Ok(app) => app.to_owned(),
        Err(problem) => {
            discard(body, body_limit).await;
            return Err(problem);
        }
    };
    let body = read(body, body_limit).await?;
    let key = idempotency_key(&headers)?;
    let request: Request = serde_json::from_slice(&body)
        .map_err(|err| Problem(StatusCode::BAD_REQUEST, "invalid_json", err.to_string()))?;
    drop(body);

    let limit = api.config.queue.expire_after_hours * 3600;
    let expires_in = request.expires_in_seconds.unwrap_or(limit);
    if !(1..=limit).contains(&expires_in) {
        return Err(Invalid(format!("expires_in_seconds must be from 1 to {limit}")).into());
    }
    let draft = message::compose(request, api.config.limits.max_recipients)?;
    if draft.raw.len() > api.config.limits.max_message_bytes {
        return Err(too_large());
    }
    let domain = draft.sender_domain();
    if !api.config.apps[&app].from_domains.contains(domain) {
        return Err(Problem(
            StatusCode::FORBIDDEN,
            "sender_not_allowed",
            format!("this key may not send from {domain}"),
        ));
    }

    let minimum = api.config.limits.min_free_disk_mb;
    let (message_id, count) = (draft.message_id.clone(), draft.recipients.len());
    let owner = app.clone();
    let submission = api
        .store
        .run(move |store| {
            if store.free_disk_mb()? < minimum {
                return Ok(None);
            }
            let expires_in = Duration::from_secs(expires_in);
            store
                .submit(&owner, key.as_deref(), &draft, expires_in)
                .map(Some)
        })
        .await?
        .ok_or_else(|| unavailable("the server is low on disk space"))?;

    let (id, repeated) = match submission {
        Submission::Accepted(id) => (id, false),
        Submission::Repeated(id) => (id, true),
        Submission::Full => {
            return Err(Problem(
                StatusCode::TOO_MANY_REQUESTS,
                "queue_full",
                "too much of this app's mail is waiting; try again later".into(),
            ));
        }
        Submission::Conflict => {
            return Err(Problem(
                StatusCode::CONFLICT,
                "idempotency_conflict",
                "this Idempotency-Key was used for a different sender or recipients".into(),
            ));
        }
    };
    if !repeated {
        info!(message = id, app, recipients = count, "accepted");
        return Ok(accepted(
            json!({ "id": id, "message_id": message_id, "repeated": false }),
        ));
    }
    // The first request decided the Message-ID.
    let lookup = id.clone();
    let earlier = api
        .store
        .run(move |store| store.message(&app, &lookup))
        .await?
        .unwrap_or_default();
    Ok(accepted(
        json!({ "id": id, "message_id": earlier["message_id"], "repeated": true }),
    ))
}

async fn status(
    State(api): State<Arc<Api>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, Problem> {
    let app = api.authenticate(&headers)?.to_owned();
    let message = api.store.run(move |store| store.message(&app, &id)).await?;
    message.map(Json).ok_or_else(not_found)
}

async fn received(
    State(api): State<Arc<Api>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, Problem> {
    let app = api.authenticate(&headers)?.to_owned();
    let mail = api.store.run(move |store| store.inbound(&app, &id)).await?;
    mail.map(Json).ok_or_else(not_found)
}

async fn received_raw(
    State(api): State<Arc<Api>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, Problem> {
    let app = api.authenticate(&headers)?.to_owned();
    let raw = api
        .store
        .run(move |store| store.inbound_raw(&app, &id))
        .await?;
    raw.map(download).ok_or_else(not_found)
}

async fn received_attachment(
    State(api): State<Arc<Api>>,
    headers: HeaderMap,
    Path((id, index)): Path<(String, usize)>,
) -> Result<Response, Problem> {
    let app = api.authenticate(&headers)?.to_owned();
    let content = api
        .store
        .run(move |store| {
            let raw = store.inbound_raw(&app, &id)?;
            Ok(raw.and_then(|raw| inbound::attachment(&raw, index)))
        })
        .await?;
    content.map(download).ok_or_else(not_found)
}

/// Content from strangers. Never with the type they claim, so that no browser would run it.
fn download(content: Vec<u8>) -> Response {
    let headers = [
        (header::CONTENT_TYPE, "application/octet-stream"),
        (header::CONTENT_DISPOSITION, "attachment"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
    ];
    (headers, content).into_response()
}

async fn suppressions(
    State(api): State<Arc<Api>>,
    headers: HeaderMap,
) -> Result<Json<Value>, Problem> {
    let app = api.authenticate(&headers)?.to_owned();
    let list = api
        .store
        .run(move |store| store.suppressions(Some(&app)))
        .await?;
    Ok(Json(json!({ "suppressions": list })))
}

async fn unsuppress(
    State(api): State<Arc<Api>>,
    headers: HeaderMap,
    Path(address): Path<String>,
) -> Result<StatusCode, Problem> {
    let app = api.authenticate(&headers)?.to_owned();
    let found = api
        .store
        .run(move |store| store.unsuppress(&app, &address))
        .await?;
    if found {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(not_found())
    }
}

/// For monitoring. Says that something is wrong, but gives no numbers away.
async fn health(State(api): State<Arc<Api>>) -> Response {
    let minimum = api.config.limits.min_free_disk_mb;
    let check = api
        .store
        .run(move |store| Ok((store.paused()?, store.free_disk_mb()? < minimum)))
        .await;
    let (status, text) = match check {
        Ok((false, false)) => (StatusCode::OK, "ok"),
        Ok((_, true)) => (StatusCode::SERVICE_UNAVAILABLE, "low disk space"),
        Ok((true, _)) => (StatusCode::SERVICE_UNAVAILABLE, "paused"),
        Err(_) => (StatusCode::SERVICE_UNAVAILABLE, "queue not available"),
    };
    (status, Json(json!({ "status": text }))).into_response()
}

impl Api {
    /// Finds the app by its key. Comparing hashes gives nothing away through timing: the caller
    /// cannot choose the hash of a guess.
    fn authenticate(&self, headers: &HeaderMap) -> Result<&str, Problem> {
        let key = headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "));
        let hash = key.map(key_hash);
        self.config
            .apps
            .iter()
            .find(|(_, app)| {
                hash.as_ref()
                    .is_some_and(|hash| app.api_key_sha256.contains(hash))
            })
            .map(|(name, _)| name.as_str())
            .ok_or_else(|| {
                Problem(
                    StatusCode::UNAUTHORIZED,
                    "unauthorized",
                    "send a valid key as 'Authorization: Bearer <key>'".into(),
                )
            })
    }
}

pub fn key_hash(key: &str) -> String {
    hex(&Sha256::digest(key))
}

fn idempotency_key(headers: &HeaderMap) -> Result<Option<String>, Problem> {
    let Some(value) = headers.get("idempotency-key") else {
        return Ok(None);
    };
    match value.to_str() {
        Ok(key) if (1..=255).contains(&key.len()) => Ok(Some(key.to_owned())),
        _ => Err(Problem(
            StatusCode::BAD_REQUEST,
            "invalid_idempotency_key",
            "Idempotency-Key must be 1 to 255 plain characters".into(),
        )),
    }
}

/// Reads a request up to a size, and not for ever.
async fn read(body: Body, limit: usize) -> Result<Vec<u8>, Problem> {
    let late = |_| {
        let message = "the request took too long".into();
        Problem(StatusCode::REQUEST_TIMEOUT, "timeout", message)
    };
    timeout(BODY_TIMEOUT, read_all(body, limit))
        .await
        .map_err(late)?
}

async fn read_all(mut body: Body, limit: usize) -> Result<Vec<u8>, Problem> {
    let mut content = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| {
            let message = "the request was cut off".into();
            Problem(StatusCode::BAD_REQUEST, "bad_request", message)
        })?;
        if let Ok(data) = frame.into_data() {
            if content.len() + data.len() > limit {
                discard(body, limit).await;
                return Err(too_large());
            }
            content.extend_from_slice(&data);
        }
    }
    Ok(content)
}

/// Reads and drops the rest of a refused request, within reason. A client that is still sending
/// when the connection closes sees a network error instead of the answer, and tries again.
async fn discard(mut body: Body, limit: usize) {
    let mut left = limit.saturating_mul(4);
    let _ = timeout(Duration::from_secs(30), async {
        while let Some(Ok(frame)) = body.frame().await {
            left = left.saturating_sub(frame.data_ref().map_or(0, |data| data.len()));
            if left == 0 {
                break;
            }
        }
    })
    .await;
}

fn accepted(body: Value) -> Response {
    (StatusCode::ACCEPTED, Json(body)).into_response()
}

fn not_found() -> Problem {
    Problem(
        StatusCode::NOT_FOUND,
        "not_found",
        "there is nothing here".into(),
    )
}

fn too_large() -> Problem {
    Problem(
        StatusCode::PAYLOAD_TOO_LARGE,
        "too_large",
        "the message is too large".into(),
    )
}

fn unavailable(message: &str) -> Problem {
    Problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "unavailable",
        message.into(),
    )
}
