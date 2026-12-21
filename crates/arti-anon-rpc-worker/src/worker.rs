//! The worker's main loop.
//!
//! Read the deploying application's configuration, start a Tor client, tell
//! the host when it can carry traffic, then answer the host's calls until it
//! stops sending them.
//!
//! # Configuration
//!
//! The host passes the application's configuration through untouched
//! (anon-rpc SPEC §7.1). This worker accepts:
//!
//! - a gateway's KPS address, `"<ip>:<port>:<certhash>"`;
//! - a list of such addresses; or
//! - an object: `{ gateways, logLevel?, bootstrap? }`, where `gateways` is
//!   either of the above, `logLevel` is one of `"trace"`, `"debug"`, `"info"`
//!   (the default), `"warn"`, `"error"`, and `bootstrap` is the bytes of a
//!   directory snapshot in the format a gateway serves at
//!   `/bootstrap.zip.zst`.
//!
//! There is no default gateway. A gateway sees which relays this worker
//! connects to, so the choice belongs to whoever deploys the worker, not to
//! code that many deployments share.

use std::rc::Rc;

use tracing::level_filters::LevelFilter;
use tracing::{error, info, warn};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use wasm_bindgen::prelude::*;

use crate::client::TorClient;
use crate::gateway::Gateways;
use crate::host::{self, describe, Host};

/// What the deploying application asked for.
struct Config {
    /// Gateway addresses. Never empty.
    gateways: Vec<String>,
    /// The least severe level to log.
    log_level: LevelFilter,
    /// A directory snapshot to start from, if the application supplied one.
    snapshot: Option<Vec<u8>>,
}

/// The log levels a configuration may name.
const LOG_LEVELS: [(&str, LevelFilter); 5] = [
    ("trace", LevelFilter::TRACE),
    ("debug", LevelFilter::DEBUG),
    ("info", LevelFilter::INFO),
    ("warn", LevelFilter::WARN),
    ("error", LevelFilter::ERROR),
];

/// A non-empty list of strings from a string or an array of strings.
fn string_list(v: &JsValue) -> Option<Vec<String>> {
    if let Some(one) = v.as_string() {
        return (!one.is_empty()).then(|| vec![one]);
    }
    let array = v.dyn_ref::<js_sys::Array>()?;
    let list: Option<Vec<String>> = array.iter().map(|x| x.as_string()).collect();
    list.filter(|l| !l.is_empty())
}

impl Config {
    /// Read the configuration the host was given.
    ///
    /// Anything unusable is an error for the application to fix, rather than
    /// something to guess around: the message goes back through
    /// `signalFailed`.
    fn parse(config: &JsValue) -> Result<Self, String> {
        // The shorthand forms carry only gateways.
        if let Some(gateways) = string_list(config) {
            return Ok(Self {
                gateways,
                log_level: LevelFilter::INFO,
                snapshot: None,
            });
        }
        let field = |name: &str| {
            if config.is_object() {
                js_sys::Reflect::get(config, &name.into()).unwrap_or_default()
            } else {
                JsValue::UNDEFINED
            }
        };

        let gateways = string_list(&field("gateways")).ok_or(
            "no gateway configured. Supply gateway KPS address(es) in the worker's configuration, \
             e.g. { gateways: [\"<ip>:<port>:<certhash>\", ...] } or \"<ip>:<port>:<certhash>\". \
             There is no default gateway.",
        )?;

        let level = field("logLevel");
        let log_level = if level.is_undefined() {
            // The host keeps a bounded buffer of log entries and may drop
            // them when it fills (SPEC §13.1). Arti at `debug` would push out
            // the lines that explain a failure.
            LevelFilter::INFO
        } else {
            let name = level.as_string();
            LOG_LEVELS
                .iter()
                .find(|(n, _)| Some(*n) == name.as_deref())
                .map(|(_, filter)| *filter)
                .ok_or_else(|| {
                    let names: Vec<_> =
                        LOG_LEVELS.iter().map(|(n, _)| format!("\"{n}\"")).collect();
                    format!(
                        "invalid logLevel in the worker's configuration; expected one of {}",
                        names.join(", ")
                    )
                })?
        };

        let bytes = field("bootstrap");
        let snapshot = if bytes.is_undefined() {
            None
        } else {
            // Configuration arrives by structured clone, so bytes are a
            // Uint8Array or an ArrayBuffer.
            let bytes = match bytes.dyn_into::<js_sys::Uint8Array>() {
                Ok(array) => Some(array.to_vec()),
                Err(other) => other
                    .dyn_into::<js_sys::ArrayBuffer>()
                    .ok()
                    .map(|b| js_sys::Uint8Array::new(&b).to_vec()),
            };
            Some(bytes.filter(|b| !b.is_empty()).ok_or(
                "invalid bootstrap in the worker's configuration; expected the non-empty bytes of a \
                 /bootstrap.zip.zst snapshot as a Uint8Array or ArrayBuffer",
            )?)
        };

        Ok(Self {
            gateways,
            log_level,
            snapshot,
        })
    }
}

/// Sends `tracing` events to the host's log (SPEC §13).
struct HostLog(send_wrapper::SendWrapper<host::Log>);

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for HostLog {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut message = Message::default();
        event.record(&mut message);
        let line = format!("{}: {}", event.metadata().target(), message.0);
        // The host has no `trace`. Delivery is best-effort: a host that
        // throws on an entry has lost a log line, nothing more.
        let _ = match *event.metadata().level() {
            tracing::Level::TRACE | tracing::Level::DEBUG => self.0.debug(&line),
            tracing::Level::INFO => self.0.info(&line),
            tracing::Level::WARN => self.0.warn(&line),
            tracing::Level::ERROR => self.0.error(&line),
        };
    }
}

/// An event's message, followed by its other fields as `name = value`.
#[derive(Default)]
struct Message(String);

impl tracing::field::Visit for Message {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write;
        let _ = match (field.name(), self.0.is_empty()) {
            ("message", _) => write!(self.0, "{value:?}"),
            (name, true) => write!(self.0, "{name} = {value:?}"),
            (name, false) => write!(self.0, ", {name} = {value:?}"),
        };
    }
}

/// How long to wait before bootstrap attempt `attempt + 1`:
/// min(1s·2^(attempt-1), 60s), jittered to 50–100% so that many workers
/// started together don't retry together.
fn bootstrap_backoff_ms(attempt: u32) -> u32 {
    let exp = 60_000f64.min(1_000.0 * 2f64.powi(attempt.saturating_sub(1).min(16) as i32));
    (exp * (0.5 + js_sys::Math::random() * 0.5)) as u32
}

/// Runs when the WebAssembly module is instantiated.
#[cfg(not(test))]
#[wasm_bindgen(start)]
fn start() {
    console_error_panic_hook::set_once();
    // No capability object means this isn't running as an anon-rpc worker,
    // and there is nothing for it to do.
    if let Some(host) = host::host() {
        wasm_bindgen_futures::spawn_local(run(host));
    }
}

/// The worker, from its first instruction to its last.
#[cfg_attr(test, allow(dead_code))]
async fn run(host: Host) {
    // A configuration that can't work is permanent: say so, and stop.
    let config = match Config::parse(&host.config()) {
        Ok(config) => config,
        Err(message) => return host.signal_failed(&message),
    };
    let gateways = match Gateways::new(&config.gateways, &host.kps()) {
        Ok(gateways) => gateways,
        Err(message) => return host.signal_failed(&message),
    };

    let _ = tracing_subscriber::registry()
        .with(config.log_level)
        .with(HostLog(send_wrapper::SendWrapper::new(host.log())))
        .try_init();
    info!(
        "arti-anon-rpc-worker {}: using {} gateway(s), log level {}",
        env!("CARGO_PKG_VERSION"),
        gateways.len(),
        config.log_level
    );

    // Starting up, on the other hand, is retried for as long as it takes. An
    // unreachable gateway or a network that is down is a passing condition,
    // and the host's `ready` simply stays pending until it passes.
    let mut attempt = 0;
    let mut client = loop {
        attempt += 1;
        let started = async {
            let client = TorClient::create(
                Rc::clone(&gateways),
                host.storage(),
                config.snapshot.clone(),
            )
            .await?;
            client.ready().await?;
            Ok::<_, JsValue>(client)
        };
        match started.await {
            Ok(client) => break client,
            Err(e) => {
                let delay = bootstrap_backoff_ms(attempt);
                warn!(
                    "bootstrap attempt {attempt} failed; retrying in {:.1}s: {}",
                    delay as f64 / 1000.0,
                    describe(&e)
                );
                gloo_timers::future::TimeoutFuture::new(delay).await;
            }
        }
    };
    info!("Tor ready");
    host.signal_ready();

    loop {
        let call = match host.accept_call().await {
            Ok(call) => call,
            Err(e) => {
                // The host has gone away, or is shutting the worker down.
                error!("acceptCall failed: {}", describe(&e));
                client.close();
                gateways.close();
                return;
            }
        };
        // Kinds this worker doesn't know are ignored (SPEC §8).
        if call.kind() != "fetch" {
            continue;
        }
        // Each call is answered with a promise, so a slow one doesn't hold up
        // the next.
        let response = client.fetch(call.url(), call.request_init());
        call.respond(&wasm_bindgen_futures::future_to_promise(response));
    }
}
