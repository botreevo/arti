//! Reaching Tor relays through a gateway.
//!
//! A worker can't open a TCP connection. What its host gives it instead is
//! KPS: byte streams to a server named by its address and certificate hash
//! (anon-rpc SPEC §10). An arti-kps-gateway is such a server. On each stream
//! it speaks KPS-HTTP/1 (the gateway's PROTOCOL.md): HTTP/1.1 syntax, one
//! exchange per stream. This module is the client half of that protocol:
//!
//! - `CONNECT <ip>:<port>` turns the stream into a TCP connection to a relay
//!   (PROTOCOL.md §4). The gateway sees the relay's address and how much is
//!   sent, and nothing else: Tor's own TLS runs inside the tunnel.
//! - `GET <path>` fetches something the gateway serves, such as the directory
//!   snapshot used for fast bootstrap (PROTOCOL.md §3).
//!
//! [`Gateways`] holds every gateway the deploying application configured and
//! chooses between them.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::rc::Rc;

use futures::future::{FutureExt, LocalBoxFuture, Shared};
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;
use web_sys::{ReadableStreamDefaultReader, WritableStreamDefaultWriter};

use crate::host::{self, describe, forget, KpsConn, KpsStream};
use crate::runtime::{JsProxyStream, RelayDialer};

/// How long a dial may take before the attempt is abandoned.
const DIAL_TIMEOUT_MS: u32 = 30_000;
/// How long opening a stream on an established connection may take.
const OPEN_STREAM_TIMEOUT_MS: u32 = 20_000;
/// Budget for one attempt on one gateway: dial, open a stream, and read the
/// response head.
const ATTEMPT_TIMEOUT_MS: u32 = 15_000;
/// How long to wait for the explanation that follows an error status.
const ERROR_BODY_TIMEOUT_MS: u32 = 2_000;
/// Cooldown after a gateway's first failure; doubles with each further one.
const COOLDOWN_BASE_MS: f64 = 2_000.0;
/// Ceiling on the cooldown.
const COOLDOWN_MAX_MS: f64 = 60_000.0;
/// How many gateways carry traffic at once.
const PREFERRED_GATEWAYS: usize = 2;
/// A response head longer than this is not one a gateway sends.
const MAX_HEAD_LEN: usize = 16 * 1024;

/// The certificate hash of a KPS address, `<ip>:<port>:<certhash>` with an
/// IPv6 host in brackets.
///
/// The host parses the address again when it dials. Checking the shape here
/// turns a mistyped address into a configuration error at startup, and yields
/// the certhash, which is the `Host` value PROTOCOL.md §3.2 asks for.
pub fn certhash_of(address: &str) -> Result<&str, String> {
    let malformed = || {
        format!("malformed gateway address (expected <ip>:<port>:<certhash> or [ipv6]:<port>:<certhash>): {address}")
    };
    if address.contains("://") {
        return Err(format!(
            "a gateway is named by its KPS address (\"ip:port:certhash\"), not a URL: {address}"
        ));
    }
    let rest = match address.strip_prefix('[') {
        Some(bracketed) => {
            let (ip, rest) = bracketed.split_once("]:").ok_or_else(malformed)?;
            if ip.is_empty() {
                return Err(malformed());
            }
            rest
        }
        None => {
            let (ip, rest) = address.split_once(':').ok_or_else(malformed)?;
            if ip.is_empty() {
                return Err(malformed());
            }
            rest
        }
    };
    // What's left is "<port>:<certhash>"; a certhash never contains ':'.
    let (port, certhash) = rest.split_once(':').ok_or_else(malformed)?;
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) || certhash.is_empty() {
        return Err(malformed());
    }
    match port.parse::<u32>() {
        Ok(1..=65535) => Ok(certhash),
        _ => Err(format!("gateway address port out of range: {address}")),
    }
}

/// The start of an HTTP/1.1 response.
#[derive(Debug, PartialEq)]
struct Head {
    /// The status code.
    status: u16,
    /// The reason phrase, which may be empty.
    reason: String,
    /// Bytes that arrived after the head: the start of the body, or of the
    /// tunnel.
    extra: Vec<u8>,
}

/// Parse a response head out of `buf`, if all of it has arrived.
fn parse_head(buf: &[u8]) -> Result<Option<Head>, String> {
    let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        if buf.len() > MAX_HEAD_LEN {
            return Err("response head too long".into());
        }
        return Ok(None);
    };
    let head = String::from_utf8_lossy(&buf[..end]);
    let status_line = head.split("\r\n").next().unwrap_or_default();
    let malformed = || format!("malformed status line: {status_line}");
    let rest = status_line
        .strip_prefix("HTTP/1.1 ")
        .ok_or_else(malformed)?;
    let (code, reason) = match rest.split_once(' ') {
        Some((code, reason)) => (code, reason.trim()),
        None => (rest, ""),
    };
    if code.len() != 3 {
        return Err(malformed());
    }
    let status = code.parse().map_err(|_| malformed())?;
    Ok(Some(Head {
        status,
        reason: reason.to_string(),
        extra: buf[end + 4..].to_vec(),
    }))
}

/// The next chunk from `reader`, or `None` at the end of the stream.
async fn read_chunk(reader: &ReadableStreamDefaultReader) -> Result<Option<Vec<u8>>, String> {
    let step = JsFuture::from(reader.read())
        .await
        .map_err(|e| describe(&e))?;
    let get = |name: &str| js_sys::Reflect::get(&step, &name.into()).unwrap_or_default();
    if get("done").is_truthy() {
        return Ok(None);
    }
    match get("value").dyn_into::<js_sys::Uint8Array>() {
        Ok(chunk) => Ok(Some(chunk.to_vec())),
        Err(_) => Err("stream yielded something other than bytes".into()),
    }
}

/// Read a response head from `reader`.
async fn read_head(reader: &ReadableStreamDefaultReader) -> Result<Head, String> {
    let mut buf = Vec::new();
    loop {
        if let Some(head) = parse_head(&buf)? {
            return Ok(head);
        }
        match read_chunk(reader).await? {
            Some(chunk) => buf.extend_from_slice(&chunk),
            None => return Err("stream ended before the response head".into()),
        }
    }
}

/// Write all of `bytes` to `writer`.
async fn write_all(writer: &WritableStreamDefaultWriter, bytes: &[u8]) -> Result<(), String> {
    let chunk = js_sys::Uint8Array::from(bytes);
    JsFuture::from(writer.write_with_chunk(&chunk))
        .await
        .map_err(|e| describe(&e))?;
    Ok(())
}

/// `fut`'s output, unless it takes longer than `ms`.
async fn within<T>(
    ms: u32,
    what: &str,
    fut: impl Future<Output = Result<T, String>>,
) -> Result<T, String> {
    let timer = gloo_timers::future::TimeoutFuture::new(ms);
    futures::pin_mut!(fut, timer);
    match futures::future::select(fut, timer).await {
        futures::future::Either::Left((out, _)) => out,
        futures::future::Either::Right(_) => Err(format!("{what}: timed out")),
    }
}

/// The reader and writer of a newly opened stream.
fn lock(
    stream: &KpsStream,
) -> Result<(ReadableStreamDefaultReader, WritableStreamDefaultWriter), String> {
    let reader = stream.readable().get_reader().unchecked_into();
    let writer = stream.writable().get_writer().map_err(|e| describe(&e))?;
    Ok((reader, writer))
}

/// The streams open on one KPS connection.
///
/// A KPS client doesn't always settle a stream's pending read when the
/// connection under it dies, and a read that never settles would hang whatever
/// is waiting on it: a relay channel, or a whole bootstrap. So each stream is
/// listed here while it is open, and when the connection closes every listed
/// stream is cancelled.
#[derive(Default)]
struct OpenStreams {
    /// The next key to hand out.
    next: u64,
    /// The open streams. `None` once the connection has closed.
    streams: Option<HashMap<u64, (ReadableStreamDefaultReader, KpsStream)>>,
}

/// An established connection to a gateway.
#[derive(Clone)]
struct Conn {
    /// The connection.
    kps: KpsConn,
    /// What is open on it.
    open: Rc<RefCell<OpenStreams>>,
}

/// Cancel a stream's read and close it.
fn tear_down(reader: &ReadableStreamDefaultReader, stream: &KpsStream) {
    forget(reader.cancel());
    stream.close();
}

impl Conn {
    /// List a stream as open. If the connection has already closed, the
    /// stream is torn down instead.
    fn track(&self, reader: &ReadableStreamDefaultReader, stream: &KpsStream) -> u64 {
        let mut open = self.open.borrow_mut();
        let id = open.next;
        open.next += 1;
        match open.streams.as_mut() {
            Some(streams) => {
                streams.insert(id, (reader.clone(), stream.clone()));
            }
            None => tear_down(reader, stream),
        }
        id
    }

    /// Stop listing a stream.
    fn untrack(&self, id: u64) {
        if let Some(streams) = self.open.borrow_mut().streams.as_mut() {
            streams.remove(&id);
        }
    }
}

/// A dial that every caller waiting on the same connection shares.
type SharedDial = Shared<LocalBoxFuture<'static, Result<Conn, String>>>;

/// One arti-kps-gateway.
pub struct Gateway {
    /// Its KPS address.
    address: String,
    /// The certificate hash from that address.
    certhash: String,
    /// The host's KPS transport.
    kps: host::Kps,
    /// The current connection, or the dial that will produce it, with a
    /// number that tells one from the next.
    conn: RefCell<Option<(u64, SharedDial)>>,
    /// The number for the next connection.
    next_conn: Cell<u64>,
    /// Whether this gateway has been asked if it is a demo instance.
    demo_checked: Cell<bool>,
}

impl Gateway {
    /// A gateway at `address`. Nothing is dialed until it is first used.
    fn new(address: &str, kps: host::Kps) -> Result<Rc<Self>, String> {
        let address = address.trim();
        Ok(Rc::new(Self {
            address: address.to_string(),
            certhash: certhash_of(address)?.to_string(),
            kps,
            conn: RefCell::new(None),
            next_conn: Cell::new(0),
            demo_checked: Cell::new(false),
        }))
    }

    /// The connection to this gateway, dialing if there isn't one.
    ///
    /// Callers that arrive while a dial is in progress wait on that dial.
    /// Each caller's own wait is bounded by its attempt budget; the dial
    /// itself carries on for whoever else is waiting.
    async fn connection(self: &Rc<Self>) -> Result<Conn, String> {
        let dial = {
            let mut slot = self.conn.borrow_mut();
            match slot.as_ref() {
                Some((_, dial)) => dial.clone(),
                None => {
                    let id = self.next_conn.get();
                    self.next_conn.set(id + 1);
                    let dial = Self::dial(Rc::clone(self), id).boxed_local().shared();
                    *slot = Some((id, dial.clone()));
                    dial
                }
            }
        };
        dial.await
    }

    /// Forget connection `id`, so that the next use dials again.
    fn forget_conn(&self, id: u64) {
        let mut slot = self.conn.borrow_mut();
        if matches!(slot.as_ref(), Some((current, _)) if *current == id) {
            *slot = None;
        }
    }

    /// Dial this gateway, and arrange for the cleanup when the connection ends.
    async fn dial(this: Rc<Self>, id: u64) -> Result<Conn, String> {
        let kps = match this.kps.dial(&this.address, DIAL_TIMEOUT_MS).await {
            Ok(kps) => kps,
            Err(e) => {
                this.forget_conn(id);
                return Err(format!("dial {}: {}", this.address, describe(&e)));
            }
        };
        let conn = Conn {
            kps,
            open: Rc::new(RefCell::new(OpenStreams {
                next: 0,
                streams: Some(HashMap::new()),
            })),
        };

        let closed = conn.kps.closed();
        let (weak, open) = (Rc::downgrade(&this), Rc::clone(&conn.open));
        wasm_bindgen_futures::spawn_local(async move {
            // `closed` may resolve or reject; the connection is gone either way.
            let _ = JsFuture::from(closed).await;
            if let Some(gateway) = weak.upgrade() {
                gateway.forget_conn(id);
            }
            let streams = open.borrow_mut().streams.take();
            for (reader, stream) in streams.into_iter().flatten().map(|(_, s)| s) {
                tear_down(&reader, &stream);
            }
        });

        this.check_demo();
        Ok(conn)
    }

    /// Warn, once, if this gateway says it is a demonstration instance
    /// (`"demo": true` in `/metadata.json`, PROTOCOL.md §5).
    ///
    /// Nothing waits for this and nothing fails because of it: a gateway that
    /// never answers the question is still a working gateway.
    fn check_demo(self: &Rc<Self>) {
        if self.demo_checked.replace(true) {
            return;
        }
        let this = Rc::clone(self);
        wasm_bindgen_futures::spawn_local(async move {
            let Ok((200, body)) =
                within(10_000, "GET /metadata.json", this.get("/metadata.json")).await
            else {
                return;
            };
            let demo = serde_json::from_slice::<serde_json::Value>(&body)
                .is_ok_and(|meta| meta.get("demo") == Some(&serde_json::Value::Bool(true)));
            if demo {
                tracing::warn!(
                    "Gateway {} reports itself as a demo instance: limited capacity, and it may \
                     disappear at any time. Run your own gateway for anything real.",
                    this.address
                );
            }
        });
    }

    /// One `GET` exchange (PROTOCOL.md §3): the status, and the body read to
    /// the end of the stream.
    ///
    /// Only the head is deadlined, not the body: a directory snapshot is
    /// megabytes, and a slow link must not be mistaken for a dead gateway.
    async fn get(self: &Rc<Self>, path: &str) -> Result<(u16, Vec<u8>), String> {
        let what = format!("GET {path}");
        let (conn, stream, reader, head) = within(ATTEMPT_TIMEOUT_MS, &what, async {
            let conn = self.connection().await?;
            let stream = conn
                .kps
                .open_stream(OPEN_STREAM_TIMEOUT_MS)
                .await
                .map_err(|e| describe(&e))?;
            let (reader, writer) = lock(&stream)?;
            let request = format!("GET {path} HTTP/1.1\r\nHost: {}\r\n\r\n", self.certhash);
            write_all(&writer, request.as_bytes()).await?;
            // Closing the write half marks the end of the (empty) request body.
            JsFuture::from(writer.close())
                .await
                .map_err(|e| describe(&e))?;
            let head = read_head(&reader).await.inspect_err(|_| stream.close())?;
            Ok((conn, stream, reader, head))
        })
        .await?;

        let id = conn.track(&reader, &stream);
        let mut body = head.extra;
        let outcome = loop {
            match read_chunk(&reader).await {
                Ok(Some(chunk)) => body.extend_from_slice(&chunk),
                Ok(None) => break Ok((head.status, body)),
                Err(e) => break Err(format!("{what}: {e}")),
            }
        };
        conn.untrack(id);
        stream.close();
        outcome
    }

    /// Open a tunnel to the relay at `target` (PROTOCOL.md §4).
    ///
    /// Also returns the stream's `closed` promise, so the caller can tell
    /// when the tunnel has ended.
    async fn connect(
        self: &Rc<Self>,
        target: &str,
    ) -> Result<(JsProxyStream, js_sys::Promise), String> {
        let what = format!("CONNECT {target}");
        within(ATTEMPT_TIMEOUT_MS, &what, async {
            let conn = self.connection().await?;
            let stream = conn
                .kps
                .open_stream(OPEN_STREAM_TIMEOUT_MS)
                .await
                .map_err(|e| describe(&e))?;
            let (reader, writer) = lock(&stream)?;
            // The write half stays open: tunnel bytes follow.
            let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
            let head = async {
                write_all(&writer, request.as_bytes()).await?;
                read_head(&reader).await
            }
            .await
            .inspect_err(|_| stream.close())?;

            if head.status != 200 {
                // An error response carries a short plain-text explanation.
                // The gateway ends the stream after it, but only once it has
                // seen the end of the request, so finish our half first; and
                // the explanation isn't worth waiting long for.
                let mut text = head.extra;
                let _ = within(ERROR_BODY_TIMEOUT_MS, "", async {
                    JsFuture::from(writer.close())
                        .await
                        .map_err(|e| describe(&e))?;
                    while let Some(chunk) = read_chunk(&reader).await? {
                        text.extend_from_slice(&chunk);
                    }
                    Ok(())
                })
                .await;
                stream.close();
                let text = String::from_utf8_lossy(&text);
                let detail = if text.trim().is_empty() {
                    head.reason.as_str()
                } else {
                    text.trim()
                };
                return Err(format!("{what}: {} {detail}", head.status));
            }

            let id = conn.track(&reader, &stream);
            let closed = stream.closed();
            let ended = closed.clone();
            wasm_bindgen_futures::spawn_local(async move {
                let _ = JsFuture::from(ended).await;
                conn.untrack(id);
            });
            Ok((
                JsProxyStream::from_kps(stream, reader, writer, head.extra),
                closed,
            ))
        })
        .await
    }

    /// Close the connection, and every tunnel on it.
    fn close(&self) {
        if let Some((_, dial)) = self.conn.borrow_mut().take() {
            if let Some(Ok(conn)) = dial.peek() {
                conn.kps.close();
            }
        }
    }
}

/// What is known about how one gateway is doing.
struct GatewayState {
    /// The gateway.
    gateway: Rc<Gateway>,
    /// Tunnels it carries, and attempts in progress on it.
    in_flight: Cell<u32>,
    /// Failures since it last worked.
    failures: Cell<u32>,
    /// When it may next be chosen ahead of a working gateway, on the
    /// [`now_ms`] clock.
    not_before: Cell<f64>,
}

/// Milliseconds since the epoch.
fn now_ms() -> f64 {
    js_sys::Date::now()
}

/// Every configured gateway, and the choice between them.
///
/// The configured list is an unordered set. Each worker shuffles it once, so
/// that independent workers given the same list spread across it, and then
/// keeps to the first two that work.
pub struct Gateways {
    /// The gateways, in this worker's own order of preference.
    states: Vec<Rc<GatewayState>>,
}

impl Gateways {
    /// The gateways at `addresses`, reached over `kps`.
    pub fn new(addresses: &[String], kps: &host::Kps) -> Result<Rc<Self>, String> {
        let mut states = Vec::new();
        for address in addresses {
            states.push(Rc::new(GatewayState {
                gateway: Gateway::new(address, kps.clone())?,
                in_flight: Cell::new(0),
                failures: Cell::new(0),
                not_before: Cell::new(0.0),
            }));
        }
        // Fisher-Yates.
        for i in (1..states.len()).rev() {
            let j = (js_sys::Math::random() * (i + 1) as f64) as usize;
            states.swap(i, j.min(i));
        }
        Ok(Rc::new(Self { states }))
    }

    /// Gateways in the order to try them for one operation.
    ///
    /// The first two that aren't cooling down are the preferred set, and
    /// between those the one carrying less goes first: a slow or stalled
    /// gateway accumulates work in flight and stops being chosen, with no
    /// probing. The sort is stable, so with equal load the shuffled order
    /// holds and a quiet worker keeps to one gateway. Gateways that are
    /// cooling down come last, soonest-ready first: trying one that recently
    /// failed beats failing without trying.
    fn candidates(&self) -> Vec<Rc<GatewayState>> {
        let now = now_ms();
        let (mut ready, mut cooling): (Vec<_>, Vec<_>) = self
            .states
            .iter()
            .cloned()
            .partition(|s| s.not_before.get() <= now);
        let preferred = ready.len().min(PREFERRED_GATEWAYS);
        ready[..preferred].sort_by_key(|s| s.in_flight.get());
        cooling.sort_by(|a, b| a.not_before.get().total_cmp(&b.not_before.get()));
        ready.extend(cooling);
        ready
    }

    /// Record that `state`'s gateway worked.
    fn succeeded(state: &GatewayState) {
        state.failures.set(0);
        state.not_before.set(0.0);
    }

    /// Record that `state`'s gateway failed, and cool it off for
    /// min(base·2^(n-1), max), jittered to 50–100%.
    fn failed(state: &GatewayState) {
        let failures = state.failures.get() + 1;
        state.failures.set(failures);
        let exp = COOLDOWN_MAX_MS.min(COOLDOWN_BASE_MS * 2f64.powi(failures as i32 - 1));
        state
            .not_before
            .set(now_ms() + exp * (0.5 + js_sys::Math::random() * 0.5));
    }

    /// Open a tunnel to the relay at `target`.
    ///
    /// Every gateway is tried for the same target. A gateway that refuses
    /// must never change which relay is connected to, or a hostile one could
    /// steer the choice of guard by refusing selectively.
    pub async fn connect(&self, target: &str) -> io::Result<JsProxyStream> {
        let mut errors = Vec::new();
        for state in self.candidates() {
            state.in_flight.set(state.in_flight.get() + 1);
            match state.gateway.connect(target).await {
                Ok((stream, closed)) => {
                    Self::succeeded(&state);
                    // Counted for as long as the tunnel lives, not just the
                    // handshake, so a gateway carrying many reads as busy.
                    wasm_bindgen_futures::spawn_local(async move {
                        let _ = JsFuture::from(closed).await;
                        state.in_flight.set(state.in_flight.get().saturating_sub(1));
                    });
                    return Ok(stream);
                }
                Err(e) => {
                    state.in_flight.set(state.in_flight.get().saturating_sub(1));
                    Self::failed(&state);
                    errors.push(format!("{}: {e}", state.gateway.address));
                }
            }
        }
        Err(io::Error::other(format!(
            "all gateways failed for {target}: {}",
            errors.join("; ")
        )))
    }

    /// Fetch `path` from a gateway, moving on to the next if one fails.
    pub async fn get(&self, path: &str) -> Result<Vec<u8>, String> {
        let mut errors = Vec::new();
        for state in self.candidates() {
            match state.gateway.get(path).await {
                Ok((200, body)) => {
                    Self::succeeded(&state);
                    return Ok(body);
                }
                // The gateway answered, so it isn't down; it just doesn't
                // have this.
                Ok((status, _)) => {
                    errors.push(format!("{}: status {status}", state.gateway.address))
                }
                Err(e) => {
                    Self::failed(&state);
                    errors.push(format!("{}: {e}", state.gateway.address));
                }
            }
        }
        Err(format!(
            "all gateways failed for {path}: {}",
            errors.join("; ")
        ))
    }

    /// How many gateways are configured.
    pub fn len(&self) -> usize {
        self.states.len()
    }

    /// Close every gateway connection.
    pub fn close(&self) {
        for state in &self.states {
            state.gateway.close();
        }
    }
}

/// Lets a [`WasmRuntime`](crate::runtime::WasmRuntime) open its relay
/// connections through these gateways.
pub struct GatewayDialer(pub Rc<Gateways>);

impl RelayDialer for GatewayDialer {
    fn dial(&self, addr: SocketAddr) -> Pin<Box<dyn Future<Output = io::Result<JsProxyStream>>>> {
        let gateways = Rc::clone(&self.0);
        Box::pin(async move { gateways.connect(&addr.to_string()).await })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certhash_from_addresses() {
        assert_eq!(certhash_of("198.51.100.7:12298:uEiAxk9Qw"), Ok("uEiAxk9Qw"));
        assert_eq!(
            certhash_of("[2001:db8::7]:12298:uEiAxk9Qw"),
            Ok("uEiAxk9Qw")
        );
    }

    #[test]
    fn malformed_addresses_are_refused() {
        for bad in [
            "",
            "198.51.100.7",
            "198.51.100.7:12298",
            "198.51.100.7:12298:",
            ":12298:uEiAxk9Qw",
            "198.51.100.7:0x1bb:uEiAxk9Qw",
            "198.51.100.7:0:uEiAxk9Qw",
            "198.51.100.7:65536:uEiAxk9Qw",
            "[2001:db8::7:12298:uEiAxk9Qw",
            "https://gateway.example",
        ] {
            assert!(certhash_of(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn head_waits_for_the_blank_line() {
        assert_eq!(parse_head(b"HTTP/1.1 200 OK\r\n"), Ok(None));
        assert_eq!(parse_head(b""), Ok(None));
    }

    #[test]
    fn head_keeps_what_follows_it() {
        let head = parse_head(b"HTTP/1.1 200 OK\r\nX: y\r\n\r\ntunnel bytes")
            .unwrap()
            .unwrap();
        assert_eq!(
            head,
            Head {
                status: 200,
                reason: "OK".into(),
                extra: b"tunnel bytes".to_vec()
            }
        );
    }

    #[test]
    fn head_without_a_reason() {
        let head = parse_head(b"HTTP/1.1 403\r\n\r\n").unwrap().unwrap();
        assert_eq!((head.status, head.reason.as_str()), (403, ""));
    }

    #[test]
    fn head_that_is_not_http_is_an_error() {
        assert!(parse_head(b"SSH-2.0-OpenSSH\r\n\r\n").is_err());
        assert!(parse_head(b"HTTP/1.1 20 OK\r\n\r\n").is_err());
        assert!(parse_head(&vec![b'a'; MAX_HEAD_LEN + 1]).is_err());
    }
}
