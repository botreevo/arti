//! The anon-rpc capability API, as this worker sees it.
//!
//! An anon-rpc worker's whole platform is one global object, `anonRpcWorker`,
//! that its host creates before the worker's first instruction (anon-rpc
//! SPEC §7). Everything this crate asks of the outside world goes through the
//! imports declared here: byte streams to a gateway (§10), key-value storage
//! (§11), logging (§13), and the calls the host wants served (§8).
//!
//! These declarations are the only description of that API in this crate, and
//! nothing checks them against the specification at build time. Running the
//! built worker under a conforming host is what does (see the crate README).
//!
//! Only the members this worker uses are declared.

use js_sys::{Function, Object, Promise, Reflect};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;

#[wasm_bindgen]
extern "C" {
    /// §7: the capability object.
    pub type Host;

    /// The host's global. `None` if this code is running somewhere that isn't
    /// an anon-rpc worker.
    #[wasm_bindgen(thread_local_v2, js_name = anonRpcWorker)]
    static HOST: Option<Host>;

    /// Tell the host the worker can serve calls.
    #[wasm_bindgen(method, js_name = signalReady)]
    pub fn signal_ready(this: &Host);

    /// Tell the host the worker will never be able to serve calls.
    #[wasm_bindgen(method, js_name = signalFailed)]
    fn signal_failed_raw(this: &Host, reason: &JsValue);

    /// Resolves to the next [`Call`].
    #[wasm_bindgen(method, js_name = acceptCall)]
    fn accept_call_raw(this: &Host) -> Promise;

    /// §7.1: the deploying application's configuration, as a structured clone.
    #[wasm_bindgen(method, getter)]
    pub fn config(this: &Host) -> JsValue;

    /// §10: the KPS transport.
    #[wasm_bindgen(method, getter)]
    pub fn kps(this: &Host) -> Kps;

    /// §11: storage scoped to this worker.
    #[wasm_bindgen(method, getter)]
    pub fn storage(this: &Host) -> Storage;

    /// §13: the host's log.
    #[wasm_bindgen(method, getter)]
    pub fn log(this: &Host) -> Log;

    // ---- §8: inbound calls ------------------------------------------------

    /// One call from the host. Only `kind == "fetch"` is defined so far.
    pub type Call;

    #[wasm_bindgen(method, getter)]
    pub fn kind(this: &Call) -> String;

    #[wasm_bindgen(method, getter)]
    pub fn url(this: &Call) -> String;

    /// §9: the request init, or undefined.
    #[wasm_bindgen(method, getter, js_name = requestInit)]
    pub fn request_init(this: &Call) -> JsValue;

    /// Answer the call with a promise of a §9 response.
    #[wasm_bindgen(method)]
    pub fn respond(this: &Call, response: &Promise);

    // ---- §10: KPS ---------------------------------------------------------

    #[derive(Clone)]
    pub type Kps;

    /// Resolves to a [`KpsConn`] to the peer at `addr` ("ip:port:certhash").
    #[wasm_bindgen(method, js_name = dial)]
    fn dial_raw(this: &Kps, addr: &str, opts: &JsValue) -> Promise;

    #[derive(Clone)]
    pub type KpsConn;

    /// Resolves to a [`KpsStream`].
    #[wasm_bindgen(method, js_name = openStream)]
    fn open_stream_raw(this: &KpsConn, opts: &JsValue) -> Promise;

    /// Settles when the connection has closed. May reject.
    #[wasm_bindgen(method, getter)]
    pub fn closed(this: &KpsConn) -> Promise;

    #[wasm_bindgen(method, js_name = close)]
    fn close_raw(this: &KpsConn) -> Promise;

    #[derive(Clone)]
    pub type KpsStream;

    #[wasm_bindgen(method, getter)]
    pub fn readable(this: &KpsStream) -> web_sys::ReadableStream;

    #[wasm_bindgen(method, getter)]
    pub fn writable(this: &KpsStream) -> web_sys::WritableStream;

    /// Settles when both halves of the stream have closed. May reject.
    #[wasm_bindgen(method, getter)]
    pub fn closed(this: &KpsStream) -> Promise;

    #[wasm_bindgen(method, js_name = close)]
    fn close_raw(this: &KpsStream) -> Promise;

    // ---- §11: storage -----------------------------------------------------

    #[derive(Clone)]
    pub type Storage;

    /// Resolves to a `Uint8Array`, or undefined if the key is absent.
    #[wasm_bindgen(method, js_name = get)]
    fn get_raw(this: &Storage, key: &str) -> Promise;

    #[wasm_bindgen(method, js_name = set)]
    fn set_raw(this: &Storage, key: &str, value: &js_sys::Uint8Array) -> Promise;

    #[wasm_bindgen(method, js_name = delete)]
    fn delete_raw(this: &Storage, key: &str) -> Promise;

    /// An `AsyncIterable` of keys.
    #[wasm_bindgen(method, js_name = list)]
    fn list_raw(this: &Storage, opts: &JsValue) -> JsValue;

    // ---- §13: logging -----------------------------------------------------

    #[derive(Clone)]
    pub type Log;

    #[wasm_bindgen(method, catch)]
    pub fn debug(this: &Log, message: &str) -> Result<(), JsValue>;
    #[wasm_bindgen(method, catch)]
    pub fn info(this: &Log, message: &str) -> Result<(), JsValue>;
    #[wasm_bindgen(method, catch)]
    pub fn warn(this: &Log, message: &str) -> Result<(), JsValue>;
    #[wasm_bindgen(method, catch)]
    pub fn error(this: &Log, message: &str) -> Result<(), JsValue>;
}

/// The host's capability object, if there is one.
pub fn host() -> Option<Host> {
    HOST.with(|h| {
        h.as_ref()
            .map(|h| h.unchecked_ref::<JsValue>().clone().unchecked_into())
    })
}

/// `{ [name]: value }`.
fn object_with(name: &str, value: &JsValue) -> JsValue {
    let o = Object::new();
    // Setting a property on a new plain object can't fail.
    let _ = Reflect::set(&o, &name.into(), value);
    o.into()
}

/// Options carrying a signal that aborts after `ms`.
///
/// The host's operations have no deadlines of their own, and one that never
/// settles would hold its caller forever, so every call that can wait on the
/// network gets one.
fn deadline(ms: u32) -> JsValue {
    object_with("signal", &web_sys::AbortSignal::timeout_with_u32(ms))
}

impl Host {
    /// Report a permanent failure, with a message for whoever deployed this.
    pub fn signal_failed(&self, message: &str) {
        self.signal_failed_raw(&object_with("message", &message.into()));
    }

    /// The next call from the host.
    pub async fn accept_call(&self) -> Result<Call, JsValue> {
        Ok(JsFuture::from(self.accept_call_raw())
            .await?
            .unchecked_into())
    }
}

impl Kps {
    /// Open a connection to `addr`, giving up after `timeout_ms`.
    pub async fn dial(&self, addr: &str, timeout_ms: u32) -> Result<KpsConn, JsValue> {
        Ok(JsFuture::from(self.dial_raw(addr, &deadline(timeout_ms)))
            .await?
            .unchecked_into())
    }
}

impl KpsConn {
    /// Open a stream, giving up after `timeout_ms`.
    pub async fn open_stream(&self, timeout_ms: u32) -> Result<KpsStream, JsValue> {
        Ok(JsFuture::from(self.open_stream_raw(&deadline(timeout_ms)))
            .await?
            .unchecked_into())
    }

    /// Close the connection, and every stream on it.
    pub fn close(&self) {
        forget(self.close_raw());
    }
}

impl KpsStream {
    /// Close both halves of the stream.
    pub fn close(&self) {
        forget(self.close_raw());
    }
}

impl Storage {
    /// The value stored under `key`.
    pub async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, JsValue> {
        let v = JsFuture::from(self.get_raw(key)).await?;
        Ok(v.dyn_into::<js_sys::Uint8Array>().ok().map(|a| a.to_vec()))
    }

    /// Store `value` under `key`.
    pub async fn set(&self, key: &str, value: &[u8]) -> Result<(), JsValue> {
        JsFuture::from(self.set_raw(key, &js_sys::Uint8Array::from(value))).await?;
        Ok(())
    }

    /// Remove `key`.
    pub async fn delete(&self, key: &str) -> Result<(), JsValue> {
        JsFuture::from(self.delete_raw(key)).await?;
        Ok(())
    }

    /// Every key that starts with `prefix`.
    pub async fn list(&self, prefix: &str) -> Result<Vec<String>, JsValue> {
        let iterable = self.list_raw(&object_with("prefix", &prefix.into()));
        let make: Function =
            Reflect::get(&iterable, &js_sys::Symbol::async_iterator())?.dyn_into()?;
        let iterator: js_sys::AsyncIterator = make.call0(&iterable)?.unchecked_into();
        let mut keys = Vec::new();
        loop {
            let step = JsFuture::from(iterator.next()?).await?;
            if Reflect::get(&step, &"done".into())?.is_truthy() {
                return Ok(keys);
            }
            if let Some(key) = Reflect::get(&step, &"value".into())?.as_string() {
                keys.push(key);
            }
        }
    }
}

/// Let a promise settle by itself.
///
/// A rejected promise that nothing handles is reported by the JS engine as an
/// unhandled rejection, so one whose outcome we don't care about still needs a
/// handler.
pub fn forget(promise: Promise) {
    wasm_bindgen_futures::spawn_local(async move {
        let _ = JsFuture::from(promise).await;
    });
}

/// What a caught JS value says, for a log line or an error message.
pub fn describe(e: &JsValue) -> String {
    if let Some(err) = e.dyn_ref::<js_sys::Error>() {
        return String::from(err.message());
    }
    if let Some(s) = e.as_string() {
        return s;
    }
    // KPS reports failures as `{ code, message }` objects.
    let field = |name: &str| {
        Reflect::get(e, &name.into())
            .ok()
            .and_then(|v| v.as_string())
    };
    match (field("code"), field("message")) {
        (Some(code), Some(message)) => format!("{code}: {message}"),
        (Some(one), None) | (None, Some(one)) => one,
        (None, None) => format!("{e:?}"),
    }
}
