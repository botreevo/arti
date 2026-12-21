// Runs the built worker under the published anon-rpc browser host, in
// headless Chromium, and checks what it does there. This is the test that
// holds the Rust declarations in src/host.rs to the real capability API.
//
// By default everything is local: a gateway started from this tree with
// --no-sync, and no connection to the Tor network. That covers the worker's
// startup, its KPS-HTTP/1 exchanges with a gateway, and bytes moving through
// a tunnel, and it stops short of a Tor handshake.
//
// With GATEWAY=<ip:port:certhash> it instead makes one request through the
// real Tor network by way of that gateway, which has to be a running
// arti-kps-gateway that this machine can reach over UDP.
//
// Before running:
//   crates/arti-anon-rpc-worker/build-worker.sh
//   cargo build -p arti-kps-gateway      (not needed with GATEWAY)
//   npm install                          (in this directory)

import { spawn } from "node:child_process";
import { mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { createServer as createHttpServer } from "node:http";
import { createRequire } from "node:module";
import { createServer as createTcpServer } from "node:net";
import { createSocket } from "node:dgram";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { keccak_256 } from "@noble/hashes/sha3";
import { build as esbuild } from "esbuild";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");

const here = dirname(fileURLToPath(import.meta.url));
const top = resolve(here, "../../../..");
const WORKER = process.env.WORKER ?? join(top, "target/anon-rpc-worker/anon-rpc-worker.js");
const GATEWAY_BIN = process.env.GATEWAY_BIN ?? join(top, "target/debug/arti-kps-gateway");
const WORKER_ADDR = "0xabc0000000000000000000000000000000000001";

const cleanups = [];
const cleanup = async () => {
  for (const fn of cleanups.splice(0).reverse()) await Promise.resolve(fn()).catch(() => {});
};
let failed = false;
function check(label, ok, detail) {
  console.log(`  ${ok ? "ok  " : "FAIL"} ${label}${ok || !detail ? "" : `\n       ${detail}`}`);
  if (!ok) failed = true;
}

// ---- The host page -------------------------------------------------------
//
// A host finds a worker through a contract that names its hash and where to
// fetch it (SPEC §4). The contract here is a mock provider in the page.

const toHex = (b) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
const enc = new TextEncoder();
const selector = (sig) => "0x" + toHex(keccak_256(enc.encode(sig))).slice(0, 8);
const word = (n) => { const o = new Uint8Array(32); for (let i = 31; i >= 0 && n > 0; i--) { o[i] = n & 0xff; n = Math.floor(n / 256); } return o; };
const concat = (arrs) => { const o = new Uint8Array(arrs.reduce((s, a) => s + a.length, 0)); let n = 0; for (const a of arrs) { o.set(a, n); n += a.length; } return o; };
const pad32 = (b) => { const o = new Uint8Array(Math.ceil(b.length / 32) * 32 || 32); o.set(b); return o; };
function encodeStringArray(strings) {
  const items = strings.map((s) => enc.encode(s));
  const heads = []; const tails = []; let off = items.length * 32;
  for (const item of items) { heads.push(word(off)); const tail = concat([word(item.length), pad32(item)]); tails.push(tail); off += tail.length; }
  return concat([word(0x20), concat([word(items.length), ...heads, ...tails])]);
}

async function openHostPage() {
  const workerBytes = new Uint8Array(await readFile(WORKER));
  const workerHash = "0x" + toHex(keccak_256(workerBytes));
  console.log(`worker: ${(workerBytes.length / 1e6).toFixed(2)} MB, keccak256 ${workerHash.slice(0, 18)}…`);

  const host = await esbuild({
    entryPoints: [require.resolve("@anon-rpc/browser-harness")],
    bundle: true, format: "esm", platform: "browser", target: "es2022", write: false, logLevel: "warning",
  });
  const page_html = `<!doctype html><meta charset="utf-8"><body>
<script type="module">
  import { AnonRpcWorker } from "/host.js";
  window.AnonRpcWorker = AnonRpcWorker;
</script>`;
  const server = createHttpServer((req, res) => {
    const send = (status, type, body) =>
      res.writeHead(status, { "content-type": type, "access-control-allow-origin": "*" }).end(body);
    const url = req.url.split("?")[0];
    if (url === "/") return send(200, "text/html", page_html);
    if (url === "/host.js") return send(200, "text/javascript", Buffer.from(host.outputFiles[0].contents));
    if (url === "/worker.js") return send(200, "text/javascript", Buffer.from(workerBytes));
    send(404, "text/plain", "not found");
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  cleanups.push(() => server.close());
  const origin = `http://127.0.0.1:${server.address().port}`;

  const ethCallMap = {
    [WORKER_ADDR]: {
      [selector("workerHash()")]: workerHash,
      [selector("workerResolvers()")]: "0x" + toHex(encodeStringArray([`${origin}/worker.js`])),
    },
  };

  const browser = await chromium.launch({ args: ["--no-sandbox"] });
  cleanups.push(() => browser.close());
  const page = await browser.newPage();
  page.on("pageerror", (e) => console.log(`  [page error] ${e.message}`));
  await page.goto(`${origin}/`);
  await page.waitForFunction(() => "AnonRpcWorker" in window, null, { timeout: 10_000 });
  return { page, ethCallMap };
}

// Start a worker with `config` and report what happened within `waitMs`:
// whether `ready` settled, and every line the worker logged. If `until` is
// given (a regular expression source), stop as soon as a line matches it.
function runWorker(page, ethCallMap, config, { waitMs, until }) {
  return page.evaluate(async ({ addr, ethCallMap, config, waitMs, until }) => {
    const provider = {
      request: async ({ method, params }) => {
        const ret = method === "eth_call" && ethCallMap[params[0].to]?.[params[0].data.slice(0, 10)];
        if (!ret) throw new Error(`no mock for ${method}`);
        return ret;
      },
    };
    const worker = new window.AnonRpcWorker({ address: addr, config, preExisting: { rpcProvider: provider } });
    const out = { ready: "pending", error: "", logs: [] };
    worker.ready.then(() => { out.ready = "resolved"; }, (e) => { out.ready = "rejected"; out.error = String(e?.message ?? e); });
    const done = new AbortController();
    const stop = until ? new RegExp(until) : null;
    (async () => {
      for (;;) {
        const { level, args } = await worker.acceptLog({ signal: done.signal });
        const line = `${level}: ${args.join(" ")}`;
        out.logs.push(line);
        if (stop?.test(line)) done.abort();
      }
    })().catch(() => {});
    const deadline = Date.now() + waitMs;
    while (Date.now() < deadline && !done.signal.aborted && !(out.ready !== "pending" && !stop)) {
      await new Promise((r) => setTimeout(r, 50));
    }
    done.abort();
    // Closing the worker rejects a pending `ready`, so report it as it was.
    const result = { ...out, logs: [...out.logs] };
    worker.close();
    return result;
  }, { addr: WORKER_ADDR, ethCallMap, config, waitMs, until });
}

// ---- A local gateway -----------------------------------------------------

// Start arti-kps-gateway with no directory sync. `relay` is the one address
// its CONNECT allowlist holds; `dialOverride`, if set, is where every tunnel
// is really connected to (a test hook in the gateway).
async function startGateway({ relay, dialOverride }) {
  const dir = await mkdtemp(join(tmpdir(), "arti-anon-rpc-worker-test-"));
  cleanups.push(() => rm(dir, { recursive: true, force: true }));
  const data = join(dir, "data");
  await mkdir(join(data, "keccak"), { recursive: true });
  // Not a snapshot at all: the worker should say so and carry on.
  await writeFile(join(data, "bootstrap.zip"), new Uint8Array(1024));
  await writeFile(join(data, "bootstrap.zip.zst"), new Uint8Array(16));
  // With --no-sync the allowlist is read from the `r` lines of this file.
  const [ip, port] = relay.split(":");
  await writeFile(join(data, "consensus-microdesc.txt"), `r mock AAAAAAAAAAAAAAAAAAAAAAAAAAA 2026-01-01 00:00:00 ${ip} ${port} 0\n`);

  const udp = createSocket("udp4");
  await new Promise((r) => udp.bind(0, "127.0.0.1", r));
  const kpsPort = udp.address().port;
  await new Promise((r) => udp.close(r));

  const config = join(dir, "config.json5");
  await writeFile(config, JSON.stringify({
    data_dir: data,
    kps_port: kpsPort,
    kps_key_file: join(dir, "kps.key"),
    keccak_repo: "",
    keccak_branch: "",
    keccak_poll_interval: 86400,
    keccak_manual_sync_min_interval: 1800,
    demo: true,
    advertised_addresses: ["127.0.0.1"],
    tunnel_max: 1000, tunnel_per_ip: 1000, tunnel_per_conn: 1000, conn_per_ip: 1000,
    tunnel_idle_timeout: 300, tunnel_max_lifetime: 3600,
  }));

  const child = spawn(GATEWAY_BIN, ["--config", config, "run", "--no-sync", "--no-mirror"], {
    env: {
      ...process.env,
      ARTI_KPS_GATEWAY_ALLOW_LOCAL_TARGETS: "1",
      ARTI_KPS_GATEWAY_GITHUB_API: "http://127.0.0.1:1",
      ARTI_KPS_GATEWAY_GITHUB_RAW: "http://127.0.0.1:1",
      ...(dialOverride ? { ARTI_KPS_GATEWAY_TEST_DIAL_OVERRIDE: dialOverride } : {}),
      RUST_LOG: "info,arti_kps_gateway=debug",
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  cleanups.push(() => child.kill());
  let output = "";
  const address = await new Promise((resolvePromise, reject) => {
    const timer = setTimeout(() => reject(new Error(`gateway did not print its address:\n${output}`)), 20_000);
    const onData = (chunk) => {
      output += chunk;
      const m = output.match(/127\.0\.0\.1:\d+:u[A-Za-z0-9_-]+/);
      if (m) { clearTimeout(timer); resolvePromise(m[0]); }
    };
    child.stdout.on("data", onData);
    child.stderr.on("data", onData);
    child.on("exit", (code) => reject(new Error(`gateway exited (${code}):\n${output}`)));
  });
  return { address, output: () => output };
}

// A TCP server that records what it is sent and answers each chunk with
// `reply`. Stands in for a relay: enough to see bytes cross a tunnel both ways.
async function startFakeRelay(reply) {
  const seen = { connections: 0, bytes: 0, first: null };
  const server = createTcpServer((sock) => {
    seen.connections += 1;
    sock.on("data", (d) => {
      seen.bytes += d.length;
      seen.first ??= d;
      sock.write(reply);
    });
    sock.on("error", () => {});
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  cleanups.push(() => server.close());
  return { address: `127.0.0.1:${server.address().port}`, seen };
}

// ---- The tests -----------------------------------------------------------

// One request through real Tor: start the worker, wait for it to be ready,
// and ask check.torproject.org where the request came from.
async function realTor(page, ethCallMap, gateway) {
  console.log(`\na request through Tor, via ${gateway} (bootstrap can take a minute)`);
  const r = await page.evaluate(async ({ addr, ethCallMap, gateway }) => {
    const provider = {
      request: async ({ method, params }) => {
        const ret = method === "eth_call" && ethCallMap[params[0].to]?.[params[0].data.slice(0, 10)];
        if (!ret) throw new Error(`no mock for ${method}`);
        return ret;
      },
    };
    const worker = new window.AnonRpcWorker({ address: addr, config: { gateways: [gateway] }, preExisting: { rpcProvider: provider } });
    try {
      const t0 = performance.now();
      await worker.ready;
      const readyMs = Math.round(performance.now() - t0);
      const res = await worker.fetch("https://check.torproject.org/api/ip");
      return { readyMs, status: res.status, body: await res.json() };
    } catch (e) {
      return { error: String(e?.message ?? e) };
    } finally {
      worker.close();
    }
  }, { addr: WORKER_ADDR, ethCallMap, gateway });
  check("the worker became ready and answered a fetch", !r.error, r.error);
  check("the response is HTTP 200", r.status === 200, `status ${r.status}`);
  check("check.torproject.org saw the request arrive from Tor", r.body?.IsTor === true, JSON.stringify(r.body));
  if (!r.error) console.log(`  ready in ${r.readyMs} ms; exit address ${r.body?.IP}`);
}

async function main() {
  const { page, ethCallMap } = await openHostPage();
  const run = (config, opts) => runWorker(page, ethCallMap, config, opts);

  if (process.env.GATEWAY) {
    await realTor(page, ethCallMap, process.env.GATEWAY);
    await cleanup();
    console.log(failed ? "\nFAILED" : "\nall passed");
    process.exit(failed ? 1 : 0);
  }

  console.log("\nconfiguration errors are reported through signalFailed");
  {
    const r = await run({}, { waitMs: 15_000 });
    check("no gateway: `ready` rejects and says why", r.ready === "rejected" && /no gateway configured/.test(r.error), JSON.stringify(r));
  }
  {
    const r = await run({ gateways: ["https://gateway.example"] }, { waitMs: 15_000 });
    check("a URL for a gateway: `ready` rejects and says why", r.ready === "rejected" && /not a URL/.test(r.error), JSON.stringify(r));
  }
  {
    const r = await run({ gateways: ["127.0.0.1:1:uEiA"], logLevel: "loud" }, { waitMs: 15_000 });
    check("an unknown log level: `ready` rejects and says why", r.ready === "rejected" && /invalid logLevel/.test(r.error), JSON.stringify(r));
  }

  console.log("\na gateway that refuses the relay");
  {
    // The allowlist holds one address Arti will never ask for, so every
    // CONNECT is answered 403.
    const gateway = await startGateway({ relay: "127.0.0.1:9" });
    const r = await run({ gateways: [gateway.address], logLevel: "debug" }, { waitMs: 60_000, until: "CONNECT [0-9a-f.:\\[\\]]+: 403" });
    const log = r.logs.join("\n");
    check("the worker logs through the host", /using 1 gateway\(s\), log level debug/.test(log), log.slice(0, 2000));
    check("storage was listed and found empty", /storage: loaded 0 entries/.test(log));
    check("GET /bootstrap.zip.zst reached the gateway, and its junk was rejected", /Fast bootstrap failed/.test(log), log.slice(0, 3000));
    check("the gateway's demo flag was read from /metadata.json", /reports itself as a demo instance/.test(log));
    check("a refused CONNECT is reported with the gateway's status and reason", /CONNECT [0-9a-f.:\[\]]+: 403 target is not an advertised Tor relay/.test(log), log.slice(-3000));
    check("`ready` stays pending while the network is unreachable", r.ready === "pending", `${r.ready}: ${r.error}`);
  }

  console.log("\na gateway that connects the tunnel");
  {
    // Every tunnel goes to a local server that answers with bytes that are
    // not TLS. Arti's first move on a relay connection is a TLS handshake, so
    // the server should receive a ClientHello, and the worker should fail the
    // handshake on the reply: bytes crossed the tunnel in both directions.
    const relay = await startFakeRelay(Buffer.from("this is not a TLS server\r\n"));
    const gateway = await startGateway({ relay: "127.0.0.1:9", dialOverride: relay.address });
    const r = await run({ gateways: [gateway.address], logLevel: "debug" }, { waitMs: 60_000, until: "[Tt][Ll][Ss]|handshake|InvalidContentType|corrupt" });
    const log = r.logs.join("\n");
    check("the fake relay was connected to", relay.seen.connections > 0, gateway.output().slice(-2000));
    const first = relay.seen.first;
    check("what it received is a TLS ClientHello", !!first && first[0] === 0x16 && first[5] === 0x01, first ? toHex(first.subarray(0, 16)) : "nothing received");
    check("the worker read the reply and failed the TLS handshake on it", /[Tt][Ll][Ss]|handshake|InvalidContentType|corrupt/.test(log), log.slice(-3000));
  }

  await cleanup();
  console.log(failed ? "\nFAILED" : "\nall passed");
  process.exit(failed ? 1 : 0);
}

const guard = setTimeout(async () => { console.error("timed out"); await cleanup(); process.exit(1); }, 300_000);
guard.unref();
main().catch(async (e) => { console.error(e?.stack ?? String(e)); await cleanup(); process.exit(1); });
