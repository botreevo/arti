// The last lines of the worker bundle, after wasm-bindgen's generated glue and
// the WebAssembly module as base64 (see build-worker.sh). Instantiating the
// module runs its start function (src/worker.rs), which does everything else.
const wasmBytes = Uint8Array.from(atob(wasmBase64), (c) => c.charCodeAt(0));
wasm_bindgen({ module_or_path: wasmBytes }).catch((e) => {
  anonRpcWorker.signalFailed({ message: `worker failed to start: ${e?.message ?? e}` });
});
