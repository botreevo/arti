//! An [anon-rpc] worker that serves `fetch` calls over Tor.
//!
//! anon-rpc lets a web application make requests through an anonymity network
//! without containing one. The application's host loads a *worker*: a single
//! JavaScript file, identified by its hash, whose whole platform is one
//! capability object, `anonRpcWorker`. This crate is such a worker. Built for
//! `wasm32-unknown-unknown` and packed by `build-worker.sh`, it is Arti with
//! just enough around it to live there:
//!
//! - [`host`] declares the capability API, the only JavaScript this crate
//!   talks to.
//! - [`gateway`] reaches relays through an arti-kps-gateway, over the byte
//!   streams the host provides in place of sockets.
//! - [`runtime`] is the `tor-rtcompat` runtime for a browser worker.
//! - [`storage`] keeps Arti's state in the host's key-value store.
//! - [`client`] and [`fetch`] turn a Tor stream into an HTTP exchange.
//! - [`worker`] is the main loop: start the client, then answer calls.
//!
//! [anon-rpc]: https://github.com/ethereum/anon-rpc

// The crate only *runs* on wasm32. It also compiles for the build machine
// under `cfg(test)`, so that the logic with no JavaScript in it (the snapshot
// parser, the HTTP codec, the connection pool, gateway address parsing) is
// covered by a plain `cargo test`.
#![cfg(any(target_arch = "wasm32", test))]

mod client;
mod error;
mod fast_bootstrap;
mod fetch;
mod gateway;
mod host;
mod isolation;
mod runtime;
mod storage;
mod tls;
mod worker;
