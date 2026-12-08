import { createServer } from "node:http";
import pino from "pino";
import { loadConfig } from "./config.js";
import { initErrorTracking } from "./lib/errors.js";
import { closeServer, installShutdown } from "./lib/lifecycle.js";
import { createMetrics } from "./lib/metrics.js";
import { migrate } from "./lib/migrate.js";
import { createPool } from "./lib/pool.js";
import { postAlert } from "./modules/alerts/webhook.js";
import { checkHttp, checkTls, isPrivateAddress, probeTcp, resolveHost } from "./modules/scanning/net.js";
import { MAX_ADDRESSES_PER_HOST } from "./modules/scanning/scan.js";
import { PORTS } from "./modules/scanning/catalog.js";
import { MAX_HOSTS } from "./modules/targets/schemas.js";
import { ClaudeReportWriter, noReportWriter } from "./modules/scans/llm.js";
import { ScanRepository } from "./modules/scans/repository.js";
import { processScan, type ScanWorkerDeps } from "./modules/scans/worker.js";

const config = loadConfig();
const log = pino({ level: config.LOG_LEVEL });
initErrorTracking({ dsn: config.SENTRY_DSN, environment: config.APP_ENV, release: config.GIT_SHA });
// A scan holds no connection while probing; two spare for the schedule tick, claims and backlog counts.
const pool = createPool(
  { ...config, DB_POOL_MAX: Math.min(config.DB_POOL_MAX, config.WORKER_CONCURRENCY + 2) },
  log,
  "exposure-scanner-worker",
);
await migrate(pool);
const metrics = createMetrics();
const scans = new ScanRepository(pool);
const writer = config.ANTHROPIC_API_KEY
  ? new ClaudeReportWriter(config.ANTHROPIC_API_KEY, config.REPORT_MODEL, config.LLM_TIMEOUT_MS)
  : noReportWriter;
if (!writer.enabled) log.warn("ANTHROPIC_API_KEY is not set: reports use the template");
if (config.ALLOW_PRIVATE_TARGETS) log.warn("ALLOW_PRIVATE_TARGETS is on: private addresses will be scanned (dev and CI only)");
const t = config.PROBE_TIMEOUT_MS;
const deps: ScanWorkerDeps = {
  repo: scans,
  io: {
    resolve: resolveHost,
    probe: (address, port) => probeTcp(address, port, t),
    tls: (host, address, port) => checkTls(host, address, port, t),
    http: (host, address) => checkHttp(host, address, t),
  },
  scan: { allowPrivate: config.ALLOW_PRIVATE_TARGETS, isPrivate: isPrivateAddress, concurrency: config.SCAN_CONCURRENCY },
  writer,
  postAlert: (url, secret, id, payload) =>
    postAlert(url, secret, id, payload, { allowPrivate: config.ALLOW_PRIVATE_TARGETS, timeoutMs: config.ALERT_TIMEOUT_MS }),
  metrics,
  log,
  maxAttempts: config.JOB_MAX_ATTEMPTS,
};
// A lease outlives the slowest scan: every probe timing out (plus a TLS and HTTP check per host), the model call with
// the SDK's 2 retries, and three alert attempts.
const probes = MAX_HOSTS * MAX_ADDRESSES_PER_HOST * PORTS.length;
const leaseMs =
  Math.ceil(probes / config.SCAN_CONCURRENCY) * t + MAX_HOSTS * 2 * t + config.LLM_TIMEOUT_MS * 3 + config.ALERT_TIMEOUT_MS * 3 + 60_000;

let lastLoop = Date.now();
const stop = new AbortController();

const health = createServer((req, res) => {
  void (async () => {
    if (req.url === "/metrics") {
      res.writeHead(200, { "content-type": metrics.registry.contentType }).end(await metrics.registry.metrics());
      return;
    }
    if (req.url !== "/healthz") return void res.writeHead(404).end();
    // Unhealthy if the loop has not polled for a minute (or 20 poll intervals, if longer).
    const stalled = Date.now() - lastLoop > Math.max(60_000, config.POLL_INTERVAL_MS * 20);
    res.writeHead(stalled ? 503 : 200, { "content-type": "application/json" }).end(JSON.stringify({ status: stalled ? "stalled" : "ok" }));
  })();
});
health.listen(config.WORKER_PORT, config.HOST);

const inFlight = new Set<Promise<void>>();
let loopDone: Promise<void> = Promise.resolve();
installShutdown(log, config.SHUTDOWN_TIMEOUT_MS, [
  // Stop claiming, let in-flight scans finish and record their results, then release resources.
  // Scans cut off by the deadline keep their lease and are picked up again once it expires.
  async () => {
    stop.abort();
    await loopDone;
    await Promise.allSettled(inFlight);
  },
  () => closeServer(health),
  () => pool.end(),
]);

function start(p: Promise<void>, what: object) {
  const tracked = p
    .catch((err: unknown) => log.error({ err, ...what }, "scan failed to record; it will be retried after its lease"))
    .finally(() => {
      inFlight.delete(tracked);
      wake(); // a slot is free: claim the next scan now rather than at the next poll
    });
  inFlight.add(tracked);
}

let wake = () => {};
let lastSlow = 0;

async function tick() {
  // Scheduling and the backlog count run once per poll interval; claiming runs whenever a slot frees up.
  if (Date.now() - lastSlow >= config.POLL_INTERVAL_MS) {
    lastSlow = Date.now();
    await scans.enqueueDue();
    metrics.queueBacklog.set({ queue: "scans" }, await scans.backlog());
  }
  const free = config.WORKER_CONCURRENCY - inFlight.size;
  const claimed = free > 0 ? await scans.claim(free, leaseMs) : [];
  for (const s of claimed) start(processScan(s, deps), { scanId: s.id });
  return claimed.length;
}

async function loop() {
  while (!stop.signal.aborted) {
    let claimed = 0;
    try {
      claimed = await tick();
    } catch (err) {
      log.error({ err }, "worker tick failed");
    }
    lastLoop = Date.now();
    metrics.workerLastLoop.set(lastLoop / 1000);
    if (claimed > 0 && inFlight.size < config.WORKER_CONCURRENCY) continue;
    await new Promise<void>((resolve) => {
      const done = () => {
        clearTimeout(timer);
        stop.signal.removeEventListener("abort", done);
        wake = () => {};
        resolve();
      };
      const timer = setTimeout(done, config.POLL_INTERVAL_MS);
      stop.signal.addEventListener("abort", done);
      wake = done;
    });
  }
}

loopDone = loop();
await loopDone;
