# arti-anon-rpc-worker

An [anon-rpc](https://github.com/ethereum/anon-rpc) worker that serves `fetch`
calls over Tor. It is Arti compiled to WebAssembly and packed into one
JavaScript file.

**Status: prototype.** It builds, and it runs under the anon-rpc browser host
as far as opening tunnels to relays through a gateway. It has not yet made a
request through the Tor network. See [What has been run](#what-has-been-run).

## What it is

anon-rpc lets a web application make requests through an anonymity network
without containing one. The application's *host* loads a *worker*: a single
JavaScript file, identified by its hash, that can touch nothing but one
object, `anonRpcWorker`. Through that object the host gives the worker

- byte streams to servers named by address and certificate hash (KPS),
- a key-value store of its own,
- a log, and
- the `fetch` calls the application wants made.

This crate is a worker whose anonymity network is Tor. A browser can't open a
TCP connection to a relay, so the worker reaches relays through an
[arti-kps-gateway](../arti-kps-gateway), over KPS. The gateway carries bytes
to the relay the worker names. Tor's own TLS and circuit cryptography run in
the worker, inside those bytes.

It came from [tor-js](https://github.com/ethereum/tor-js), which is a
JavaScript library with a TypeScript layer around a WebAssembly core. Here the
TypeScript layer is gone: the anon-rpc capability object takes the place of
the library's storage backends, KPS dialers and public API, and what the
TypeScript did with it (the gateway client, the worker loop) is Rust.

## Where the JavaScript is

| | |
|---|---|
| `src/host.rs` | Rust declarations of the capability API. The only JavaScript interface this crate uses. |
| `worker-tail.js` | The last few lines of the built file, which instantiate the WebAssembly. |
| `tests/browser/run.mjs` | The test that runs the built worker under a real host, in a real browser. |

Everything else is Rust. Some of it uses browser types through `web-sys`
and `js-sys` (streams, promises, abort signals), and keeps to JavaScript's
rules for them while doing so: see the comments on `forget` in `src/host.rs`
and on `AbortListener` in `src/client.rs`.

## Building

```
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version <the wasm-bindgen version in Cargo.lock>
crates/arti-anon-rpc-worker/build-worker.sh
```

This writes `target/anon-rpc-worker/anon-rpc-worker.js` and prints its
SHA-256. That file is the worker.

## Configuration

Whoever deploys the worker gives its host a configuration, which reaches the
worker unchanged:

```js
{
  gateways: ["198.51.100.7:12298:uEiAxk...9Qw"],  // required; one or more
  logLevel: "info",                                // optional
  bootstrap: snapshotBytes,                        // optional
}
```

A bare address, or a list of addresses, is accepted in place of the object.
There is no default gateway. See `src/worker.rs`.

## Testing

Logic with no JavaScript in it (the HTTP codec, the connection pool, the
snapshot parser, gateway address and response parsing) is tested natively:

```
cargo test -p arti-anon-rpc-worker
```

The built worker is tested in headless Chromium under the published
`@anon-rpc/browser-harness`, against a gateway started from this tree:

```
crates/arti-anon-rpc-worker/build-worker.sh
cargo build -p arti-kps-gateway
cd crates/arti-anon-rpc-worker/tests/browser
npm install
npm test
```

Neither needs the Tor network. To make one request through it, give the
browser test a running gateway:

```
GATEWAY=<ip>:<port>:<certhash> npm test
```

## What has been run

Run, and passing:

- the native tests;
- in the browser, offline: configuration errors reported to the host; logging
  through the host; reading the host's storage; `GET` exchanges with a gateway
  (`/bootstrap.zip.zst`, `/metadata.json`); a refused `CONNECT`; and a
  connected `CONNECT`, with a TLS ClientHello arriving at the far end and the
  reply read back.

Not yet run:

- a Tor handshake, a bootstrap, or a `fetch`. So the call loop (`acceptCall`,
  `respond`) and the response the worker hands back have only been compiled;
- writes to the host's storage;
- the gateway-selection logic with more than one gateway.

## What is missing

- **A reproducible build.** A worker is named by its hash, so two people
  building the same source have to get the same bytes. That needs a pinned
  toolchain and path remapping, as tor-js has, and a decision on `wasm-opt`.
- **A test network.** The worker uses Arti's built-in authorities and
  fallback directories. With a way to configure others it could be tested end
  to end against a local Tor network, with no access to the real one.
- **Arti's house style.** The lint blocks, `maint/` checks and changelog
  conventions that the rest of this workspace follows are not applied here.
- **Size.** The worker is about 10 MB (3.3 MB gzipped) without `wasm-opt`.
