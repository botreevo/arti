#!/usr/bin/env bash
#
# Build the anon-rpc worker: one JavaScript file with the WebAssembly module
# embedded, which is the form an anon-rpc host loads and the form whose hash
# names the worker (anon-rpc SPEC §4).
#
# Usage: build-worker.sh [OUTPUT_DIR]     (default: target/anon-rpc-worker)
#
# Needs the wasm32-unknown-unknown target and a wasm-bindgen CLI of exactly
# the version of the wasm-bindgen crate in Cargo.lock:
#
#   rustup target add wasm32-unknown-unknown
#   cargo install wasm-bindgen-cli --version <that version>
#
# wasm-opt (from binaryen) is used if it is installed, and makes the result
# smaller. Builds with and without it differ, so a published worker has to say
# which it was.

set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
top=$(cd "$here/../.." && pwd)
out=${1:-$top/target/anon-rpc-worker}
wasm=$top/target/wasm32-unknown-unknown/release/arti_anon_rpc_worker.wasm

cd "$top"
cargo build --locked -p arti-anon-rpc-worker --target wasm32-unknown-unknown --release

# `no-modules` output is a classic script that defines `wasm_bindgen`, which is
# what a host's importScripts() can load.
mkdir -p "$out/pkg"
wasm-bindgen --target no-modules --no-typescript --out-dir "$out/pkg" --out-name worker "$wasm"

if command -v wasm-opt >/dev/null; then
    wasm-opt -Oz --enable-bulk-memory --enable-nontrapping-float-to-int \
        "$out/pkg/worker_bg.wasm" -o "$out/pkg/worker_bg.wasm"
fi

# Everything goes inside one function, so the worker adds nothing to the
# global scope it shares with its host's runtime.
{
    echo '(() => {'
    cat "$out/pkg/worker.js"
    printf 'const wasmBase64 = "'
    base64 -w0 "$out/pkg/worker_bg.wasm"
    echo '";'
    cat "$here/worker-tail.js"
    echo '})();'
} > "$out/anon-rpc-worker.js"

echo "built $out/anon-rpc-worker.js"
echo "  size:   $(wc -c < "$out/anon-rpc-worker.js") bytes"
echo "  sha256: $(sha256sum "$out/anon-rpc-worker.js" | cut -d' ' -f1)"
