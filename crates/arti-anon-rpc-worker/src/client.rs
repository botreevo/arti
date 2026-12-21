//! The Tor client behind the worker's `fetch` calls.
//!
//! [`TorClient`] wraps an `arti-client` client running on
//! [`WasmRuntime`], and adds what a fetch needs on top of a Tor stream:
//! TLS, HTTP/1.1, connection reuse, and per-key isolation.

use crate::error::JsTorError;
use crate::fetch;
use crate::gateway::{GatewayDialer, Gateways};
use crate::host;
use crate::isolation::{IsolationGroups, KeyError, MAX_KEY_LEN};
use crate::runtime::WasmRuntime;
use crate::storage::HostStorage;
use crate::{fast_bootstrap, tls};

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Arc;

use arti_client::config::CfgPath;
use arti_client::{IsolationToken, StreamPrefs, TorClient as ArtiTorClient, TorClientConfig};
use tracing::{debug, info};
use wasm_bindgen::prelude::*;

/// Tor client for making HTTP requests through the Tor network
pub struct TorClient {
    inner: Option<Arc<ArtiTorClient<WasmRuntime>>>,
    tls: tls::TlsConfigs,
    /// `anonOptions.isolationKey` → Arti isolation group, with the key's own TLS
    /// session cache (see isolation.rs, tls.rs).
    isolation: RefCell<IsolationGroups<Arc<futures_rustls::rustls::ClientConfig>>>,
    /// Idle keep-alive connections (see `ConnPool`).
    pool: Rc<RefCell<ConnPool>>,
}

/// Where a connection may be reused: same isolation key (None = unkeyed),
/// scheme, host and port. Never across keys: that would put two keys'
/// requests on one circuit and one TLS session.
type PoolKey = (Option<String>, String, String, u16);
type PooledConn = Rc<RefCell<fetch::BoxedConn>>;

/// Longest an unkeyed connection waits idle in the pool; servers close idle
/// connections after anywhere from a few seconds to minutes, and a
/// `Keep-Alive: timeout=N` header shortens this to just under N.
const POOL_IDLE_MS: f64 = 30_000.0;
/// Longest a connection made for an isolation key waits idle.
///
/// OPEN DECISION (Andrew, to revisit): idle connections under different keys
/// to one host coexist while pooled, and when the client goes away (tab
/// closed, gateway lost) they all end at once, which a server can correlate.
/// Before keep-alive nothing outlived its response, so there was nothing to
/// end together. A short limit keeps the burst win (back-to-back requests
/// reuse the connection) while shrinking that window. The alternatives were
/// documenting it with the unkeyed limit, or not pooling keyed requests.
/// Also relevant: browsers throttle timers in hidden tabs (to once a second,
/// later once a minute) and fire them together, so in a background tab the
/// expiry timers stretch this bound and connections under different keys can
/// close in the same tick. `take` still checks the deadline, so nothing stale
/// is used; only the close is late.
const POOL_IDLE_MS_KEYED: f64 = 4_000.0;
/// Longest a request that can't be resent (a POST) will take a connection
/// idle. A server's close of an idle connection is a circuit round trip away,
/// so the pre-use check can miss one that just closed; such a request would
/// then fail where a new connection would have worked. Recently used
/// connections are rarely closed, so this keeps most of the reuse.
const POOL_UNRESENDABLE_MAX_IDLE_MS: f64 = 4_000.0;
/// A connection stays on the circuit it was opened on, so it is retired
/// after this long, well before arti would rotate that circuit (~10 min).
const POOL_MAX_AGE_MS: f64 = 120_000.0;
/// Idle connections per pool key, i.e. per (isolation key, origin).
const POOL_PER_ORIGIN_KEY: usize = 4;
/// Idle connections across all keys (each holds a Tor stream and, for a
/// keyed request, keeps its circuit alive). When full, a new connection is
/// not pooled: evicting another key's connection would close it at the
/// moment of this key's activity, linking the two.
const POOL_MAX_IDLE: usize = 32;

/// Milliseconds on a monotonic clock.
fn now_ms() -> f64 {
    thread_local!(static START: web_time_compat::Instant = web_time_compat::Instant::now());
    START.with(|s| s.elapsed().as_secs_f64() * 1000.0)
}

/// How long the pool may keep a connection idle, given what the response
/// said and whether it serves an isolation key; `None` if it must not be
/// pooled.
fn idle_limit_ms(keep_alive: &fetch::KeepAlive, keyed: bool) -> Option<f64> {
    let ours = if keyed {
        POOL_IDLE_MS_KEYED
    } else {
        POOL_IDLE_MS
    };
    match keep_alive {
        fetch::KeepAlive::No => None,
        fetch::KeepAlive::Yes(None) => Some(ours),
        // One second short of the server's limit, so we don't race its close.
        fetch::KeepAlive::Yes(Some(ms)) => (*ms > 1000).then(|| ours.min(*ms as f64 - 1000.0)),
    }
}

/// Whether a failed request may be sent again on a new connection: only a
/// request on a reused connection that got no answer at all, wasn't aborted,
/// and whose method is safe to repeat. A connection closing before any reply
/// doesn't prove the server didn't act on the request (over Tor, a circuit
/// can die after the exit forwarded it), so non-idempotent requests (POST
/// above all) are never resent; the caller sees the error and can retry
/// knowing what the request does. This follows Go's net/http, which retries
/// only GET, HEAD, OPTIONS and TRACE (absent an idempotency key).
fn may_resend(method: &http::Method, reused: bool, closed_unanswered: bool, aborted: bool) -> bool {
    use http::Method;
    let safe = matches!(
        *method,
        Method::GET | Method::HEAD | Method::OPTIONS | Method::TRACE
    );
    safe && reused && closed_unanswered && !aborted
}

/// Whether an idle connection still looks usable: one read poll that would
/// have to wait. A server that closed it (EOF, reset, TLS close) or wrote to
/// it unprompted (an idle-connection 408, say) makes it unusable. Checked
/// before a pooled connection is used, so a stale one is replaced before
/// anything is sent on it.
fn idle_conn_is_open(conn: &PooledConn) -> bool {
    let waker = futures::task::noop_waker();
    let mut cx = std::task::Context::from_waker(&waker);
    let mut byte = [0u8; 1];
    let mut c = conn.borrow_mut();
    matches!(
        futures::io::AsyncRead::poll_read(std::pin::Pin::new(&mut **c), &mut cx, &mut byte),
        std::task::Poll::Pending
    )
}

struct Idle {
    id: u64,
    conn: PooledConn,
    created: f64,
    since: f64,
    limit: f64,
}

impl Idle {
    fn usable(&self, now: f64) -> bool {
        now < self.deadline()
    }

    /// When this connection leaves the pool, idle or not.
    fn deadline(&self) -> f64 {
        (self.since + self.limit).min(self.created + POOL_MAX_AGE_MS)
    }
}

/// HTTP/1.1 keep-alive connections, kept per `PoolKey` after their response
/// body has been read to its exact end.
///
/// Nothing done for one key touches another key's connections: each
/// connection is closed at its own deadline by its own timer (see
/// `arm_expiry`), not swept when some other request happens to use the
/// pool, and a full pool refuses new connections instead of evicting.
/// Otherwise a server would see one key's connection close at the moment
/// another key's request arrived.
#[derive(Default)]
struct ConnPool {
    idle: HashMap<PoolKey, Vec<Idle>>,
    next_id: u64,
    /// Set by `clear` (the client closed): nothing is pooled after that, not
    /// even a connection whose response was still being read.
    closed: bool,
}

impl ConnPool {
    /// The most recently idle connection for `key` that is within its limits,
    /// has been idle less than `max_idle`, and is still open. Connections of
    /// this key that are expired or closed are dropped; other keys are not
    /// looked at.
    fn take(&mut self, key: &PoolKey, now: f64, max_idle: f64) -> Option<(PooledConn, f64)> {
        let list = self.idle.get_mut(key)?;
        let mut found = None;
        // Most recent last: anything past it in the list is idler still.
        while let Some(e) = list.pop() {
            if now - e.since >= max_idle {
                list.push(e);
                break;
            }
            if e.usable(now) && idle_conn_is_open(&e.conn) {
                found = Some((e.conn, e.created));
                break;
            }
        }
        if list.is_empty() {
            self.idle.remove(key);
        }
        found
    }

    /// Pool a connection. Returns its id and deadline, for `arm_expiry`, or
    /// `None` if it wasn't pooled (expired already, or the key or the pool is
    /// full), in which case it closes as it drops.
    fn put(
        &mut self,
        key: PoolKey,
        conn: PooledConn,
        created: f64,
        now: f64,
        limit: f64,
    ) -> Option<(u64, f64)> {
        let id = self.next_id;
        let e = Idle {
            id,
            conn,
            created,
            since: now,
            limit,
        };
        if self.closed
            || !e.usable(now)
            || self
                .idle
                .get(&key)
                .is_some_and(|l| l.len() >= POOL_PER_ORIGIN_KEY)
            || self.len() >= POOL_MAX_IDLE
        {
            return None;
        }
        self.next_id += 1;
        let deadline = e.deadline();
        self.idle.entry(key).or_default().push(e);
        Some((id, deadline))
    }

    /// Drop connection `id` of `key` if it is still idle (its timer fired).
    fn expire(&mut self, key: &PoolKey, id: u64) {
        if let Some(list) = self.idle.get_mut(key) {
            list.retain(|e| e.id != id);
            if list.is_empty() {
                self.idle.remove(key);
            }
        }
    }

    /// Drop every idle connection and stop pooling (the client is closing).
    fn clear(&mut self) {
        self.closed = true;
        self.idle.clear();
    }

    fn len(&self) -> usize {
        self.idle.values().map(Vec::len).sum()
    }
}

/// Close pooled connection `id` at `deadline` if it is still idle then. The
/// timer holds only a weak reference, so it doesn't keep a closed client's
/// pool alive.
fn arm_expiry(pool: &Rc<RefCell<ConnPool>>, key: PoolKey, id: u64, deadline: f64) {
    let pool = Rc::downgrade(pool);
    let delay = (deadline - now_ms()).max(0.0).ceil() as u32;
    wasm_bindgen_futures::spawn_local(async move {
        gloo_timers::future::TimeoutFuture::new(delay).await;
        if let Some(pool) = pool.upgrade() {
            pool.borrow_mut().expire(&key, id);
        }
    });
}

/// Handed to a response body: puts the connection back if the body ends
/// exactly at its framed end.
struct Release {
    pool: Rc<RefCell<ConnPool>>,
    key: PoolKey,
    conn: PooledConn,
    created: f64,
    limit: f64,
}

impl TorClient {
    /// Create a client and bootstrap it.
    ///
    /// Relays are reached through `gateways`, and Arti's state is kept in
    /// `storage`. If `storage` holds no directory yet, one is loaded from a
    /// snapshot: `snapshot` if the host supplied one, otherwise whatever a
    /// gateway serves at `/bootstrap.zip.zst`.
    pub async fn create(
        gateways: Rc<Gateways>,
        storage: host::Storage,
        snapshot: Option<Vec<u8>>,
    ) -> Result<TorClient, JsValue> {
        info!("Creating TorClient");

        let mut config_builder = TorClientConfig::builder();
        // Config validation requires storage paths; nothing here uses them.
        config_builder
            .storage()
            .cache_dir(CfgPath::new("/wasm/cache".to_owned()))
            .state_dir(CfgPath::new("/wasm/state".to_owned()));
        let config = config_builder.build().map_err(|e| {
            JsTorError::config(format!("Failed to build config: {}", e)).into_js_value()
        })?;

        let mut runtime = WasmRuntime::default();
        runtime.set_dialer(Rc::new(GatewayDialer(Rc::clone(&gateways))));

        info!("Loading storage...");
        let storage = HostStorage::load(storage).await.map_err(|e| {
            JsTorError::internal(format!("Failed to load storage: {}", host::describe(&e)))
                .into_js_value()
        })?;

        let fetched = async {
            match snapshot {
                Some(bytes) => {
                    info!("Fast bootstrap: using the supplied {} bytes", bytes.len());
                    Ok(bytes)
                }
                None => {
                    info!("Fast bootstrap: fetching bootstrap.zip.zst...");
                    gateways.get("/bootstrap.zip.zst").await
                }
            }
        };
        if let Err(e) = fast_bootstrap::maybe_fast_bootstrap(&storage, fetched).await {
            tracing::warn!(
                "Fast bootstrap failed (continuing normally): {}",
                host::describe(&e)
            );
        }

        let tor_client = ArtiTorClient::with_runtime(runtime)
            .config(config)
            .storage(storage)
            .create_unbootstrapped()
            .map_err(|e| {
                JsTorError::internal(format!("Failed to create client: {}", e)).into_js_value()
            })?;

        info!("Bootstrapping Tor client...");
        tor_client.bootstrap().await.map_err(|e| {
            JsTorError::bootstrap(format!("Bootstrap failed: {}", e)).into_js_value()
        })?;
        info!("Bootstrap complete!");

        Ok(TorClient {
            inner: Some(tor_client),
            tls: tls::TlsConfigs::new(make_tls_config()),
            isolation: RefCell::new(IsolationGroups::default()),
            pool: Rc::new(RefCell::new(ConnPool::default())),
        })
    }

    /// Make an HTTP request through Tor.
    ///
    /// `init` is an anon-rpc request init (SPEC §9), or undefined. Resolves
    /// to a §9 response as soon as the response headers have arrived; its
    /// body is a `ReadableStream` that reads from the Tor circuit on demand.
    pub fn fetch(
        &self,
        url: String,
        init: JsValue,
    ) -> impl std::future::Future<Output = Result<JsValue, JsValue>> {
        // Everything that borrows `self` happens here, so the returned future
        // doesn't.
        let prepared = (|| {
            let client = self
                .inner
                .as_ref()
                .map(Arc::clone)
                .ok_or_else(|| JsTorError::not_initialized().into_js_value())?;
            let iso_key = isolation_key_from_init(&init)?;
            let (isolation, tls_config) = match &iso_key {
                Some(key) => match self
                    .isolation
                    .borrow_mut()
                    .group_for(key, || self.tls.for_new_key())
                {
                    Ok(group) => (Some(group.token), group.state),
                    Err(e) => {
                        let message = match e {
                            KeyError::Empty => {
                                "anonOptions.isolationKey must not be empty".to_string()
                            }
                            KeyError::TooLong => format!(
                                "anonOptions.isolationKey is longer than {} bytes",
                                MAX_KEY_LEN
                            ),
                        };
                        return Err(JsTorError::new(
                            "INVALID_OPTIONS",
                            "validation",
                            message,
                            false,
                        )
                        .into_js_value());
                    }
                },
                None => (None, self.tls.unkeyed()),
            };
            Ok((
                client,
                iso_key,
                isolation,
                tls_config,
                Rc::clone(&self.pool),
            ))
        })();

        async move {
            let (client, iso_key, isolation, tls_config, pool) = prepared?;
            fetch_impl(&client, &url, init, tls_config, isolation, pool, iso_key).await
        }
    }

    /// Wait until the client is ready for traffic (connection usable + valid directory).
    pub async fn ready(&self) -> Result<(), JsValue> {
        use futures::StreamExt;
        let client = self
            .inner
            .as_ref()
            .ok_or_else(|| JsTorError::not_initialized().into_js_value())?;

        if client.bootstrap_status().ready_for_traffic() {
            return Ok(());
        }
        let mut events = client.bootstrap_events();
        while let Some(status) = events.next().await {
            if status.ready_for_traffic() {
                return Ok(());
            }
        }
        Err(JsTorError::bootstrap("Client failed to become ready for traffic").into_js_value())
    }

    /// Close the client and release what it holds.
    pub fn close(&mut self) {
        // Idle keep-alive connections hold Tor streams (and keyed circuits);
        // they go with the client.
        self.pool.borrow_mut().clear();
        self.inner = None;
        info!("TorClient closed");
    }
}

/// Build a rustls ClientConfig with the Mozilla CA bundle (compiled in via webpki-roots)
/// and the pure-Rust crypto provider (rustls-rustcrypto) for WASM compatibility.
fn make_tls_config() -> futures_rustls::rustls::ClientConfig {
    use futures_rustls::rustls;

    let provider = rustls_rustcrypto::provider();
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let mut config = rustls::ClientConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(root_store)
        .with_no_client_auth();

    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config
}

// ============================================================================
// Fetch Implementation
// ============================================================================

/// The `method` and `headers` of an anon-rpc request init (SPEC §9).
///
/// `headers` is a list of `[name, value]` pairs, which may repeat a name;
/// repeats are joined with ", ", as HTTP allows for any header that may
/// legitimately repeat.
fn method_and_headers(
    init: &JsValue,
) -> Result<(Option<String>, HashMap<String, String>), JsValue> {
    let invalid = |message: &str| {
        JsTorError::new("INVALID_OPTIONS", "validation", message, false).into_js_value()
    };
    let mut headers = HashMap::new();
    if init.is_undefined() || init.is_null() {
        return Ok((None, headers));
    }
    let get = |name: &str| {
        js_sys::Reflect::get(init, &name.into()).map_err(|_| invalid("unreadable request init"))
    };

    let method = get("method")?;
    let method = match method.as_string() {
        Some(m) => Some(m),
        None if method.is_undefined() => None,
        None => return Err(invalid("method must be a string")),
    };

    let list = get("headers")?;
    if !list.is_undefined() {
        let list: js_sys::Array = list
            .dyn_into()
            .map_err(|_| invalid("headers must be a list of [name, value] pairs"))?;
        for pair in list.iter() {
            let pair: js_sys::Array = pair
                .dyn_into()
                .map_err(|_| invalid("headers must be a list of [name, value] pairs"))?;
            let (Some(name), Some(value)) = (pair.get(0).as_string(), pair.get(1).as_string())
            else {
                return Err(invalid("header names and values must be strings"));
            };
            headers
                .entry(name)
                .and_modify(|v: &mut String| {
                    v.push_str(", ");
                    v.push_str(&value);
                })
                .or_insert(value);
        }
    }
    Ok((method, headers))
}

/// Perform a fetch request, returning an anon-rpc response (SPEC §9).
///
/// The response is produced as soon as headers arrive. Its body is a
/// `ReadableStream` that reads decoded body bytes from the Tor circuit
/// on demand (handling Content-Length, chunked, and EOF framing).
async fn fetch_impl(
    client: &ArtiTorClient<WasmRuntime>,
    url_str: &str,
    init: JsValue,
    tls_config: Arc<futures_rustls::rustls::ClientConfig>,
    isolation: Option<IsolationToken>,
    pool: Rc<RefCell<ConnPool>>,
    iso_key: Option<String>,
) -> Result<JsValue, JsValue> {
    // Parse URL
    let url = url::Url::parse(url_str).map_err(|e| {
        JsTorError::new("INVALID_URL", "validation", e.to_string(), false).into_js_value()
    })?;

    let (method, headers) = method_and_headers(&init)?;

    // Extract body and signal separately (JS objects; not handled by serde).
    let request_body = if init.is_undefined() || init.is_null() {
        fetch::RequestBody::None
    } else {
        extract_body_from_js(&init)?
    };
    let signal = extract_signal_from_js(&init)?;

    // Parse method (normalize to uppercase per Fetch spec)
    let method_upper = method.as_deref().map(str::to_ascii_uppercase);
    let method = match method_upper.as_deref() {
        Some("GET") | None => http::Method::GET,
        Some("POST") => http::Method::POST,
        Some("PUT") => http::Method::PUT,
        Some("DELETE") => http::Method::DELETE,
        Some("HEAD") => http::Method::HEAD,
        Some("OPTIONS") => http::Method::OPTIONS,
        Some("PATCH") => http::Method::PATCH,
        Some(other) => {
            return Err(JsTorError::new(
                "INVALID_METHOD",
                "validation",
                format!("Unsupported HTTP method: {}", other),
                false,
            )
            .into_js_value());
        }
    };

    // Get host and port
    let host = url.host_str().ok_or_else(|| {
        JsTorError::new("INVALID_URL", "validation", "No host in URL", false).into_js_value()
    })?;
    let port = url.port_or_known_default().ok_or_else(|| {
        JsTorError::new("INVALID_URL", "validation", "No port in URL", false).into_js_value()
    })?;
    let is_https = url.scheme() == "https";

    // Log only the origin: the full URL can carry credentials or API keys.
    info!("Fetching {}://{}:{} via Tor", url.scheme(), host, port);

    // A body we can send again (none, or bytes) may go on a pooled keep-alive
    // connection. If the server had closed it while idle (the connection was
    // found closed before any response byte), the request is sent once more
    // on a new connection: the server never read it (RFC 9112 §9.3.1), the
    // same retry browsers make. A streamed body always gets a new connection.
    let replay: Option<Option<Vec<u8>>> = match &request_body {
        fetch::RequestBody::None => Some(None),
        fetch::RequestBody::Bytes(b) => Some(Some(b.clone())),
        fetch::RequestBody::Stream(_) => None,
    };
    let pool_key: PoolKey = (iso_key, url.scheme().to_string(), host.to_string(), port);
    // A request that can't be resent only takes a recently used connection.
    let max_idle = if may_resend(&method, true, true, false) {
        f64::INFINITY
    } else {
        POOL_UNRESENDABLE_MAX_IDLE_MS
    };
    let pooled = if replay.is_some() {
        pool.borrow_mut().take(&pool_key, now_ms(), max_idle)
    } else {
        None
    };
    let reused = pooled.is_some();

    let (mut conn, mut created) = match pooled {
        Some(p) => {
            debug!("Reusing a keep-alive connection to {}:{}", host, port);
            p
        }
        None => (
            open_conn(
                client,
                host,
                port,
                isolation,
                is_https,
                Arc::clone(&tls_config),
                signal.as_ref(),
            )
            .await?,
            now_ms(),
        ),
    };

    // Perform the HTTP request — resolves as soon as headers arrive
    let shared = fetch::SharedConn::new(Rc::clone(&conn));
    let first = abortable(signal.as_ref(), async {
        fetch::exchange(
            shared.clone(),
            &url,
            method.clone(),
            headers.clone(),
            request_body,
        )
        .await
        .map_err(|e| e.into_js_value())
    })
    .await;
    let aborted = signal.as_ref().is_some_and(|s| s.aborted());
    let result = match first {
        Ok(r) => r,
        // Only a request that got no answer at all is sent again.
        Err(_) if may_resend(&method, reused, shared.closed_unanswered(), aborted) => {
            debug!(
                "Keep-alive connection to {}:{} was closed; sending on a new one",
                host, port
            );
            conn = open_conn(
                client,
                host,
                port,
                isolation,
                is_https,
                Arc::clone(&tls_config),
                signal.as_ref(),
            )
            .await?;
            created = now_ms();
            let body = match replay.clone().flatten() {
                Some(b) => fetch::RequestBody::Bytes(b),
                None => fetch::RequestBody::None,
            };
            let again = fetch::SharedConn::new(Rc::clone(&conn));
            abortable(signal.as_ref(), async {
                fetch::exchange(again, &url, method.clone(), headers.clone(), body)
                    .await
                    .map_err(|e| e.into_js_value())
            })
            .await?
        }
        // Closed with no reply but not resent: say so, rather than a generic
        // HTTP error, so a caller can tell this case apart.
        Err(_) if reused && shared.closed_unanswered() && !aborted => {
            return Err(JsTorError::closed_unanswered().into_js_value());
        }
        Err(e) => return Err(e),
    };

    let keyed = pool_key.0.is_some();
    let release = idle_limit_ms(&result.keep_alive, keyed).map(|limit| Release {
        pool,
        key: pool_key,
        conn,
        created,
        limit,
    });

    let response_headers = js_sys::Array::new();
    for (key, value) in &result.headers {
        response_headers.push(&js_sys::Array::of2(
            &key.as_str().into(),
            &value.as_str().into(),
        ));
    }

    // Convert BodyReader → futures::Stream → JS ReadableStream
    // The signal is threaded through the unfold state so abort interrupts each chunk read.
    // If the body ends exactly at its framed end, the connection goes back to the pool.
    let body_stream = futures::stream::unfold(
        (result.body_reader, signal, release),
        |(mut reader, sig, release)| async move {
            let chunk = abortable(sig.as_ref(), async {
                reader.read_chunk().await.map_err(|e| e.into_js_value())
            })
            .await;
            match chunk {
                Ok(Some(chunk)) => {
                    let arr = js_sys::Uint8Array::from(&chunk[..]);
                    Some((Ok(arr.into()), (reader, sig, release)))
                }
                Ok(None) => {
                    if let Some(r) = release.filter(|_| reader.reusable()) {
                        let pooled = r.pool.borrow_mut().put(
                            r.key.clone(),
                            r.conn,
                            r.created,
                            now_ms(),
                            r.limit,
                        );
                        if let Some((id, deadline)) = pooled {
                            arm_expiry(&r.pool, r.key, id, deadline);
                        }
                    }
                    None
                }
                Err(e) => Some((Err(e), (reader, sig, None))),
            }
        },
    );
    let readable = wasm_streams::ReadableStream::from_stream(body_stream);
    let raw_readable: web_sys::ReadableStream = readable.into_raw();

    // A plain object, not a `Response`: that is what §9 asks for, and it has
    // none of `Response`'s rules about which statuses may carry a body.
    let response = js_sys::Object::new();
    for (name, value) in [
        ("status", JsValue::from(result.status)),
        ("headers", response_headers.into()),
        ("body", raw_readable.into()),
        ("url", url.as_str().into()),
    ] {
        js_sys::Reflect::set(&response, &name.into(), &value)?;
    }
    Ok(response.into())
}

/// A new Tor stream to `host:port` (on the key's circuit), with TLS for https.
async fn open_conn(
    client: &ArtiTorClient<WasmRuntime>,
    host: &str,
    port: u16,
    isolation: Option<IsolationToken>,
    is_https: bool,
    tls_config: Arc<futures_rustls::rustls::ClientConfig>,
    signal: Option<&web_sys::AbortSignal>,
) -> Result<PooledConn, JsValue> {
    // Connect through Tor (circuit building can take several seconds)
    debug!("Connecting to {}:{}...", host, port);
    let stream = abortable(signal, async {
        match isolation {
            Some(token) => {
                let mut prefs = StreamPrefs::new();
                prefs.set_isolation(token);
                client.connect_with_prefs((host, port), &prefs).await
            }
            None => client.connect((host, port)).await,
        }
        .map_err(|e| JsTorError::connect_failed(&e).into_js_value())
    })
    .await?;
    debug!("Connected, making HTTP request...");
    let conn = abortable(signal, async {
        fetch::establish(stream, is_https, host, Some(tls_config))
            .await
            .map_err(|e| e.into_js_value())
    })
    .await?;
    Ok(Rc::new(RefCell::new(conn)))
}

/// Extract body from JavaScript FetchInit object
fn extract_body_from_js(init: &JsValue) -> Result<fetch::RequestBody, JsValue> {
    let body = js_sys::Reflect::get(init, &JsValue::from_str("body")).map_err(|e| {
        JsTorError::new(
            "INVALID_OPTIONS",
            "validation",
            format!("Failed to get body: {:?}", e),
            false,
        )
        .into_js_value()
    })?;

    if body.is_undefined() || body.is_null() {
        return Ok(fetch::RequestBody::None);
    }

    // Handle string body
    if let Some(s) = body.as_string() {
        return Ok(fetch::RequestBody::Bytes(s.into_bytes()));
    }

    // Handle Uint8Array
    if let Ok(arr) = body.clone().dyn_into::<js_sys::Uint8Array>() {
        return Ok(fetch::RequestBody::Bytes(arr.to_vec()));
    }

    // Handle ArrayBuffer
    if let Ok(buf) = body.clone().dyn_into::<js_sys::ArrayBuffer>() {
        let arr = js_sys::Uint8Array::new(&buf);
        return Ok(fetch::RequestBody::Bytes(arr.to_vec()));
    }

    // Handle a ReadableStream<Uint8Array> — streamed with chunked encoding, so
    // a large upload isn't buffered. Backpressure rides the underlying stream.
    if let Ok(rs) = body.clone().dyn_into::<web_sys::ReadableStream>() {
        use futures::StreamExt;
        let chunks = wasm_streams::ReadableStream::from_raw(rs)
            .into_stream()
            .map(|item| match item {
                Ok(chunk) => chunk
                    .dyn_into::<js_sys::Uint8Array>()
                    .map(|a| a.to_vec())
                    .map_err(|_| {
                        JsTorError::http_request("request body stream must yield Uint8Array chunks")
                    }),
                Err(e) => Err(JsTorError::http_request(format!(
                    "request body stream error: {:?}",
                    e
                ))),
            });
        return Ok(fetch::RequestBody::Stream(Box::pin(chunks)));
    }

    Err(JsTorError::new(
        "INVALID_BODY",
        "validation",
        "Body must be a string, Uint8Array, ArrayBuffer, or ReadableStream",
        false,
    )
    .into_js_value())
}

/// Read `anonOptions.isolationKey` from a JavaScript FetchInit object, if present.
///
/// Read with Reflect rather than serde so a bad type is a clear validation
/// error instead of a generic deserialization failure.
fn isolation_key_from_init(init: &JsValue) -> Result<Option<String>, JsValue> {
    let invalid = |message: &str| {
        JsTorError::new("INVALID_OPTIONS", "validation", message, false).into_js_value()
    };
    if init.is_undefined() || init.is_null() {
        return Ok(None);
    }
    let options = js_sys::Reflect::get(init, &JsValue::from_str("anonOptions"))
        .map_err(|_| invalid("unreadable anonOptions"))?;
    if options.is_undefined() {
        return Ok(None);
    }
    let value = js_sys::Reflect::get(&options, &JsValue::from_str("isolationKey"))
        .map_err(|_| invalid("anonOptions must be an object"))?;
    if value.is_undefined() {
        return Ok(None);
    }
    // Ill-formed UTF-16 is refused: conversion to UTF-8 would map distinct
    // keys (a lone surrogate, U+FFFD) to one group.
    value
        .dyn_ref::<js_sys::JsString>()
        .filter(|key| key.is_valid_utf16())
        .map(|key| Some(String::from(key)))
        .ok_or_else(|| invalid("anonOptions.isolationKey must be a well-formed string"))
}

/// Extract an AbortSignal from a JavaScript FetchInit object.
fn extract_signal_from_js(init: &JsValue) -> Result<Option<web_sys::AbortSignal>, JsValue> {
    if init.is_undefined() || init.is_null() {
        return Ok(None);
    }
    let signal = js_sys::Reflect::get(init, &JsValue::from_str("signal")).map_err(|e| {
        JsTorError::new(
            "INVALID_OPTIONS",
            "validation",
            format!("Failed to get signal: {:?}", e),
            false,
        )
        .into_js_value()
    })?;
    if signal.is_undefined() || signal.is_null() {
        return Ok(None);
    }
    signal
        .dyn_into::<web_sys::AbortSignal>()
        .map(Some)
        .map_err(|_| {
            JsTorError::new(
                "INVALID_OPTIONS",
                "validation",
                "signal must be an AbortSignal",
                false,
            )
            .into_js_value()
        })
}

/// Return an abort error if the signal has already been triggered.
fn check_aborted(signal: Option<&web_sys::AbortSignal>) -> Result<(), JsValue> {
    if let Some(s) = signal {
        if s.aborted() {
            return Err(JsTorError::aborted().into_js_value());
        }
    }
    Ok(())
}

/// Run `fut` unless `signal` aborts first, in which case `fut` is dropped
/// (closing whatever stream it owns) and an abort error is returned.
async fn abortable<T>(
    signal: Option<&web_sys::AbortSignal>,
    fut: impl std::future::Future<Output = Result<T, JsValue>>,
) -> Result<T, JsValue> {
    let Some(signal) = signal else {
        return fut.await;
    };
    check_aborted(Some(signal))?;

    let (tx, rx) = futures::channel::oneshot::channel::<()>();
    let _listener = AbortListener::new(
        signal,
        Closure::once(move || {
            let _ = tx.send(());
        }),
    )?;

    unless_aborted(rx, fut)
        .await
        .unwrap_or_else(|| Err(JsTorError::aborted().into_js_value()))
}

/// Run `fut` unless `abort` resolves first, in which case `fut` is dropped and
/// `None` is returned. `abort` is polled first, so an abort wins over I/O that
/// completes in the same wakeup.
async fn unless_aborted<F: std::future::Future>(
    abort: impl std::future::Future,
    fut: F,
) -> Option<F::Output> {
    futures::pin_mut!(abort, fut);
    match futures::future::select(abort, fut).await {
        futures::future::Either::Left(_) => None,
        futures::future::Either::Right((output, _)) => Some(output),
    }
}

/// An `abort` listener that unregisters itself before its closure is freed,
/// including when the future holding it is dropped mid-await.
struct AbortListener<'a> {
    signal: &'a web_sys::AbortSignal,
    callback: Closure<dyn FnMut()>,
}

impl<'a> AbortListener<'a> {
    fn new(
        signal: &'a web_sys::AbortSignal,
        callback: Closure<dyn FnMut()>,
    ) -> Result<Self, JsValue> {
        signal.add_event_listener_with_callback("abort", callback.as_ref().unchecked_ref())?;
        Ok(Self { signal, callback })
    }
}

impl Drop for AbortListener<'_> {
    fn drop(&mut self) {
        let _ = self
            .signal
            .remove_event_listener_with_callback("abort", self.callback.as_ref().unchecked_ref());
    }
}

#[cfg(test)]
mod tests {
    use super::unless_aborted;
    use futures::channel::oneshot;
    use futures::executor::block_on;
    use futures::future::{pending, ready};
    use std::cell::Cell;
    use std::rc::Rc;

    /// A future that never completes and records when it is dropped.
    fn pending_until_dropped(dropped: Rc<Cell<bool>>) -> impl std::future::Future<Output = u8> {
        struct OnDrop(Rc<Cell<bool>>);
        impl Drop for OnDrop {
            fn drop(&mut self) {
                self.0.set(true);
            }
        }
        let guard = OnDrop(dropped);
        async move {
            let _guard = guard;
            pending().await
        }
    }

    #[test]
    fn the_operation_completes_when_no_abort_comes() {
        assert_eq!(block_on(unless_aborted(pending::<()>(), ready(7))), Some(7));
    }

    #[test]
    fn an_abort_ends_the_wait_and_drops_the_operation() {
        let dropped = Rc::new(Cell::new(false));
        let (tx, rx) = oneshot::channel::<()>();
        tx.send(()).unwrap();
        let output = block_on(unless_aborted(rx, pending_until_dropped(dropped.clone())));
        assert_eq!(output, None);
        assert!(
            dropped.get(),
            "the interrupted operation, and the stream it owns, is dropped"
        );
    }

    #[test]
    fn an_abort_wins_over_an_operation_ready_in_the_same_wakeup() {
        assert_eq!(block_on(unless_aborted(ready(()), ready(7))), None);
    }
}

#[cfg(test)]
mod pool_tests {
    use super::*;
    use std::pin::Pin;

    /// An open connection: reads stay pending.
    struct Open;
    impl futures::io::AsyncRead for Open {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &mut [u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Pending
        }
    }
    impl futures::io::AsyncWrite for Open {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            b: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(b.len()))
        }
        fn poll_flush(
            self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_close(
            self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    fn conn() -> PooledConn {
        Rc::new(RefCell::new(Box::new(Open) as fetch::BoxedConn))
    }
    fn key(k: Option<&str>) -> PoolKey {
        (
            k.map(String::from),
            "https".into(),
            "rpc.example".into(),
            443,
        )
    }
    fn put(
        p: &mut ConnPool,
        k: PoolKey,
        c: PooledConn,
        created: f64,
        now: f64,
    ) -> Option<(u64, f64)> {
        p.put(k, c, created, now, POOL_IDLE_MS)
    }

    /// A connection the server has closed: reads return EOF.
    struct Closed;
    impl futures::io::AsyncRead for Closed {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &mut [u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(0))
        }
    }
    impl futures::io::AsyncWrite for Closed {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            b: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(b.len()))
        }
        fn poll_flush(
            self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_close(
            self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn a_connection_is_reused_only_under_its_own_key() {
        let mut p = ConnPool::default();
        put(&mut p, key(Some("addr:a")), conn(), 0.0, 0.0);
        assert!(p.take(&key(Some("addr:b")), 1.0, f64::INFINITY).is_none());
        assert!(p.take(&key(None), 1.0, f64::INFINITY).is_none());
        assert!(p.take(&key(Some("addr:a")), 1.0, f64::INFINITY).is_some());
        assert!(
            p.take(&key(Some("addr:a")), 1.0, f64::INFINITY).is_none(),
            "taken once"
        );
    }

    #[test]
    fn idle_and_old_connections_are_not_taken() {
        let mut p = ConnPool::default();
        put(&mut p, key(None), conn(), 0.0, 0.0);
        assert!(
            p.take(&key(None), POOL_IDLE_MS, f64::INFINITY).is_none(),
            "idle too long"
        );
        put(&mut p, key(None), conn(), 0.0, POOL_MAX_AGE_MS - 1.0);
        assert!(
            p.take(&key(None), POOL_MAX_AGE_MS + 1.0, f64::INFINITY)
                .is_none(),
            "too old"
        );
        assert!(
            put(&mut p, key(None), conn(), 0.0, POOL_MAX_AGE_MS).is_none(),
            "not pooled past max age"
        );
    }

    #[test]
    fn the_deadline_is_the_earlier_of_idle_and_age_limits() {
        let mut p = ConnPool::default();
        assert_eq!(
            put(&mut p, key(None), conn(), 0.0, 10.0).map(|(_, d)| d),
            Some(10.0 + POOL_IDLE_MS)
        );
        let late = POOL_MAX_AGE_MS - 1000.0;
        assert_eq!(
            put(&mut p, key(None), conn(), 0.0, late).map(|(_, d)| d),
            Some(POOL_MAX_AGE_MS)
        );
    }

    #[test]
    fn the_server_idle_timeout_and_the_key_set_the_idle_limit() {
        assert_eq!(idle_limit_ms(&fetch::KeepAlive::No, false), None);
        assert_eq!(
            idle_limit_ms(&fetch::KeepAlive::Yes(None), false),
            Some(POOL_IDLE_MS)
        );
        assert_eq!(
            idle_limit_ms(&fetch::KeepAlive::Yes(None), true),
            Some(POOL_IDLE_MS_KEYED)
        );
        assert_eq!(
            idle_limit_ms(&fetch::KeepAlive::Yes(Some(5000)), false),
            Some(4000.0)
        );
        assert_eq!(
            idle_limit_ms(&fetch::KeepAlive::Yes(Some(60_000)), true),
            Some(POOL_IDLE_MS_KEYED)
        );
        assert_eq!(
            idle_limit_ms(&fetch::KeepAlive::Yes(Some(1000)), false),
            None
        );
    }

    #[test]
    fn at_most_a_few_idle_connections_per_origin_and_key() {
        let mut p = ConnPool::default();
        for _ in 0..10 {
            put(&mut p, key(None), conn(), 0.0, 0.0);
        }
        assert_eq!(p.idle[&key(None)].len(), POOL_PER_ORIGIN_KEY);
    }

    /// One key's activity must never close another key's connection: a server
    /// would see the close at the moment of the other key's request.
    #[test]
    fn another_keys_activity_leaves_this_keys_connections_alone() {
        let mut p = ConnPool::default();
        put(&mut p, key(Some("addr:a")), conn(), 0.0, 0.0);
        // a's connection is past its deadline, but only its own timer removes it.
        let late = POOL_IDLE_MS + 1.0;
        assert!(p.take(&key(Some("addr:b")), late, f64::INFINITY).is_none());
        put(&mut p, key(Some("addr:b")), conn(), late, late);
        assert_eq!(
            p.idle[&key(Some("addr:a"))].len(),
            1,
            "b's take and put left a alone"
        );
    }

    #[test]
    fn a_full_pool_refuses_instead_of_evicting() {
        let mut p = ConnPool::default();
        for i in 0..100 {
            put(
                &mut p,
                key(Some(&format!("fresh:{i}"))),
                conn(),
                i as f64,
                i as f64,
            );
        }
        assert_eq!(p.len(), POOL_MAX_IDLE);
        assert!(
            p.idle.contains_key(&key(Some("fresh:0"))),
            "earlier keys keep their connections"
        );
        assert!(
            !p.idle.contains_key(&key(Some("fresh:99"))),
            "the new one wasn't pooled"
        );
    }

    #[test]
    fn expiry_removes_only_its_own_connection() {
        let mut p = ConnPool::default();
        let (a, _) = put(&mut p, key(None), conn(), 0.0, 0.0).unwrap();
        let (_b, _) = put(&mut p, key(None), conn(), 0.0, 1.0).unwrap();
        p.expire(&key(None), a);
        assert_eq!(p.len(), 1);
        p.expire(&key(None), a);
        assert_eq!(p.len(), 1, "expiring twice is harmless");
        p.clear();
        assert_eq!(p.len(), 0);
        assert!(p.idle.is_empty());
    }

    #[test]
    fn a_connection_the_server_closed_is_not_taken() {
        let mut p = ConnPool::default();
        let open = conn();
        put(&mut p, key(None), Rc::clone(&open), 0.0, 0.0);
        put(
            &mut p,
            key(None),
            Rc::new(RefCell::new(Box::new(Closed) as fetch::BoxedConn)),
            0.0,
            1.0,
        );
        let (got, _) = p
            .take(&key(None), 2.0, f64::INFINITY)
            .expect("the open one is still there");
        assert!(
            Rc::ptr_eq(&got, &open),
            "the closed one (most recent) was skipped"
        );
        assert!(p.take(&key(None), 2.0, f64::INFINITY).is_none());
    }

    #[test]
    fn a_request_that_cannot_be_resent_only_takes_a_recently_used_connection() {
        let mut p = ConnPool::default();
        put(&mut p, key(None), conn(), 0.0, 0.0);
        let limit = POOL_UNRESENDABLE_MAX_IDLE_MS;
        assert!(
            p.take(&key(None), limit, limit).is_none(),
            "idle too long for a POST"
        );
        assert!(
            p.take(&key(None), limit, f64::INFINITY).is_some(),
            "but still there for a GET"
        );
        put(&mut p, key(None), conn(), 0.0, 10.0);
        assert!(p.take(&key(None), 10.0 + limit - 1.0, limit).is_some());
    }

    #[test]
    fn nothing_is_pooled_after_close() {
        let mut p = ConnPool::default();
        put(&mut p, key(None), conn(), 0.0, 0.0);
        p.clear();
        assert!(
            put(&mut p, key(None), conn(), 1.0, 1.0).is_none(),
            "a response finishing after close() isn't pooled"
        );
        assert_eq!(p.len(), 0);
    }

    #[test]
    fn only_safe_methods_are_resent() {
        use http::Method;
        for m in [Method::GET, Method::HEAD, Method::OPTIONS, Method::TRACE] {
            assert!(may_resend(&m, true, true, false), "{m}");
        }
        for m in [Method::POST, Method::PUT, Method::DELETE, Method::PATCH] {
            assert!(!may_resend(&m, true, true, false), "{m} is never resent");
        }
        assert!(
            !may_resend(&Method::GET, false, true, false),
            "not on a fresh connection"
        );
        assert!(
            !may_resend(&Method::GET, true, false, false),
            "not after any answer"
        );
        assert!(
            !may_resend(&Method::GET, true, true, true),
            "not after an abort"
        );
    }
}

// Run with `npm run test:wasm`: the expiry timer needs a JS event loop.
#[cfg(all(test, target_arch = "wasm32"))]
mod pool_timer_tests {
    use super::*;
    use wasm_bindgen_test::wasm_bindgen_test;

    struct Open;
    impl futures::io::AsyncRead for Open {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &mut [u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Pending
        }
    }
    impl futures::io::AsyncWrite for Open {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            b: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(b.len()))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_close(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    fn key(k: &str) -> PoolKey {
        (
            Some(k.to_string()),
            "https".into(),
            "rpc.example".into(),
            443,
        )
    }

    #[wasm_bindgen_test]
    async fn an_idle_connection_closes_at_its_own_deadline() {
        let pool = Rc::new(RefCell::new(ConnPool::default()));
        let conn: PooledConn = Rc::new(RefCell::new(Box::new(Open) as fetch::BoxedConn));
        let weak_conn = Rc::downgrade(&conn);
        let now = now_ms();
        let (id, deadline) = pool
            .borrow_mut()
            .put(key("a"), conn, now, now, 30.0)
            .unwrap();
        let other = pool.borrow_mut().put(
            key("b"),
            Rc::new(RefCell::new(Box::new(Open) as fetch::BoxedConn)),
            now,
            now,
            10_000.0,
        );
        arm_expiry(&pool, key("a"), id, deadline);
        assert!(
            weak_conn.upgrade().is_some(),
            "still pooled before the deadline"
        );
        gloo_timers::future::TimeoutFuture::new(80).await;
        assert!(
            weak_conn.upgrade().is_none(),
            "dropped (closed) at its deadline, with no other pool activity"
        );
        assert!(
            other.is_some() && pool.borrow().len() == 1,
            "the other key's connection is untouched"
        );
    }

    #[wasm_bindgen_test]
    async fn a_timer_outliving_its_pool_is_harmless() {
        let pool = Rc::new(RefCell::new(ConnPool::default()));
        let now = now_ms();
        let (id, deadline) = pool
            .borrow_mut()
            .put(
                key("a"),
                Rc::new(RefCell::new(Box::new(Open) as fetch::BoxedConn)),
                now,
                now,
                20.0,
            )
            .unwrap();
        arm_expiry(&pool, key("a"), id, deadline);
        drop(pool);
        gloo_timers::future::TimeoutFuture::new(50).await;
    }
}
