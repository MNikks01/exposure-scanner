import { createServer, type Server } from "node:http";
import net, { type AddressInfo } from "node:net";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { buildApp, type AppDeps } from "../../src/app.js";
import { createMetrics } from "../../src/lib/metrics.js";
import { migrate } from "../../src/lib/migrate.js";
import { postAlert, sign } from "../../src/modules/alerts/webhook.js";
import { ApiKeyRepository } from "../../src/modules/auth/repository.js";
import { PORTS, type PortRule } from "../../src/modules/scanning/catalog.js";
import { isPrivateAddress, probeTcp } from "../../src/modules/scanning/net.js";
import { noReportWriter } from "../../src/modules/scans/llm.js";
import { ScanRepository } from "../../src/modules/scans/repository.js";
import { processScan, type ScanWorkerDeps } from "../../src/modules/scans/worker.js";
import { inject } from "../inject.js";

const adminUrl = process.env.DATABASE_URL;
const dbName = `es_test_${process.pid}_${Date.now()}`;
const silent = { warn() {}, error() {} };
const config: AppDeps["config"] = {
  LOG_LEVEL: "silent",
  RATE_LIMIT_PER_MINUTE: 1000,
  SCAN_RATE_LIMIT_PER_HOUR: 1000,
  TRUST_PROXY: false,
  CORS_ORIGINS: [],
  ALLOW_PRIVATE_TARGETS: false,
  SKIP_DOMAIN_VERIFICATION: false,
};
const listen = (s: net.Server | Server) => new Promise<number>((r) => s.listen(0, "127.0.0.1", () => r((s.address() as AddressInfo).port)));

describe.skipIf(!adminUrl)("exposure scanner: targets, verification, scans, reports and alerts (Postgres)", () => {
  let admin: pg.Pool;
  let pool: pg.Pool;
  let app: ReturnType<typeof buildApp>;
  /** Same database, with dev-only private targets on, for alert URLs on loopback. */
  let devApp: ReturnType<typeof buildApp>;
  let scans: ScanRepository;
  let key: string;
  let otherKey: string;
  const txt = new Map<string, string[]>();
  // Real services on loopback stand in for a customer's exposed Redis and SSH; the catalog is pointed at their ports.
  let redis: net.Server;
  let ports: PortRule[] = [];
  let hook: Server;
  let hookUrl = "";
  const alerts: { headers: Record<string, string | string[] | undefined>; body: string }[] = [];

  const auth = (k: string) => ({ authorization: `Bearer ${k}` });
  const post = (url: string, payload: object = {}, k = key, headers: Record<string, string> = {}, a = app) =>
    inject(a, { method: "POST", url, headers: { ...auth(k), ...headers }, payload });
  const get = (url: string, k = key) => inject(app, { url, headers: auth(k) });
  const deps = (over: Partial<ScanWorkerDeps> = {}): ScanWorkerDeps => ({
    repo: scans,
    io: {
      resolve: (h) => Promise.resolve(h.endsWith("example.com") ? ["127.0.0.1"] : []),
      probe: (a, p) => probeTcp(a, p, 500),
      tls: () => Promise.resolve(null),
      http: () => Promise.resolve(null),
    },
    scan: { allowPrivate: true, isPrivate: isPrivateAddress, concurrency: 10, ports },
    writer: noReportWriter,
    postAlert: (url, secret, id, payload) => postAlert(url, secret, id, payload, { allowPrivate: true, timeoutMs: 1_000 }),
    metrics: createMetrics(),
    log: silent,
    maxAttempts: 3,
    random: () => 0,
    ...over,
  });
  const drain = async (d = deps()) => {
    await scans.enqueueDue();
    for (let i = 0; i < 20; i++) {
      const claimed = await scans.claim(10, 60_000);
      if (!claimed.length) return;
      await Promise.all(claimed.map((s) => processScan(s, d)));
    }
    throw new Error("queue did not drain");
  };
  const createTarget = async (body: object, k = key) => {
    const res = await post("/v1/targets", body, k, {}, "alertUrl" in body ? devApp : app);
    expect(res.statusCode).toBe(201);
    return res.json() as { id: number; verifyToken: string; alertSecret?: string; verifyRecord: { name: string; value: string } };
  };

  beforeAll(async () => {
    admin = new pg.Pool({ connectionString: adminUrl });
    await admin.query(`CREATE DATABASE ${dbName}`);
    const url = new URL(adminUrl!);
    url.pathname = `/${dbName}`;
    pool = new pg.Pool({ connectionString: url.toString() });
    for (const p of [admin, pool]) p.on("error", () => {});
    expect(await migrate(pool)).toEqual(["001_init.sql", "002_idempotency.sql"]);
    const keys = new ApiKeyRepository(pool);
    key = await keys.create("test");
    otherKey = await keys.create("other");
    scans = new ScanRepository(pool);
    app = buildApp({ config, pool, resolveTxt: (n) => Promise.resolve(txt.get(n) ?? []) });
    devApp = buildApp({ config: { ...config, ALLOW_PRIVATE_TARGETS: true }, pool, resolveTxt: () => Promise.resolve([]) });
    redis = net.createServer((c) => c.end("-NOAUTH Authentication required.\r\n"));
    const ssh = net.createServer((c) => c.end("SSH-2.0-OpenSSH_9.6\r\n"));
    const closed = net.createServer();
    const closedPort = await listen(closed);
    closed.close();
    const rule = (port: number) => PORTS.find((p) => p.port === port)!;
    ports = [
      { ...rule(6379), port: await listen(redis) },
      { ...rule(22), port: await listen(ssh) },
      { ...rule(3389), port: closedPort },
    ];
    hook = createServer((req, res) => {
      let body = "";
      req.on("data", (c: Buffer) => (body += c.toString()));
      req.on("end", () => {
        alerts.push({ headers: req.headers, body });
        res.end();
      });
    });
    hookUrl = `http://127.0.0.1:${await listen(hook)}/hook`;
  });

  afterAll(async () => {
    redis?.close();
    await new Promise<void>((r) => (hook ? hook.close(() => r()) : r()));
    await pool?.end();
    await admin?.query(`DROP DATABASE IF EXISTS ${dbName} WITH (FORCE)`);
    await admin?.end();
  });

  it("requires a key, validates targets and scopes them to their key", async () => {
    expect((await inject(app, "/v1/targets")).statusCode).toBe(401);
    expect((await get("/v1/targets", "esk_wrong")).statusCode).toBe(401);
    expect((await post("/v1/targets", { domain: "localhost" })).statusCode).toBe(400);
    expect((await post("/v1/targets", { domain: "example.com", hosts: ["victim.org"] })).statusCode).toBe(400);
    expect((await post("/v1/targets", { domain: "example.com", alertUrl: "http://hooks.example.com/x" })).json()).toEqual({
      error: "alert url must use https",
    });
    expect((await post("/v1/targets", { domain: "example.com", alertUrl: "https://169.254.169.254/x" })).json()).toEqual({
      error: "alert url must resolve to a public address",
    });
    const t = await createTarget({ domain: "scoped.example.com" });
    expect(t.verifyRecord).toEqual({ type: "TXT", name: "_exposure-scanner.scoped.example.com", value: t.verifyToken });
    expect((await post("/v1/targets", { domain: "scoped.example.com" })).statusCode).toBe(409);
    for (const path of [`/v1/targets/${t.id}`, `/v1/targets/${t.id}/scans`]) expect((await get(path, otherKey)).statusCode).toBe(404);
    expect((await post(`/v1/targets/${t.id}/verify`, {}, otherKey)).statusCode).toBe(404);
    expect((await get("/v1/targets/abc")).statusCode).toBe(404);
  });

  it("scans nothing until the domain owner publishes the TXT record", async () => {
    const t = await createTarget({ domain: "verify.example.com" });
    expect((await post(`/v1/targets/${t.id}/scans`)).json()).toEqual({ error: "Verify ownership of the domain first" });
    await drain();
    expect((await get(`/v1/targets/${t.id}/scans`)).json().scans).toEqual([]);
    txt.set("_exposure-scanner.verify.example.com", ["v=spf1 -all", "es-verify=wrong"]);
    expect((await post(`/v1/targets/${t.id}/verify`)).statusCode).toBe(422);
    txt.set("_exposure-scanner.verify.example.com", [t.verifyToken]);
    const verified = await post(`/v1/targets/${t.id}/verify`);
    expect(verified.json()).toMatchObject({ verified: true });
    await drain();
    expect((await get(`/v1/targets/${t.id}/scans`)).json().scans).toMatchObject([{ trigger: "scheduled", status: "done" }]);
  });

  it("scans on schedule, reports in plain English, and alerts only on new exposures", async () => {
    const t = await createTarget({ domain: "shop.example.com", hosts: ["shop.example.com"], alertUrl: hookUrl });
    expect(t.alertSecret).toMatch(/^whsec_/);
    txt.set("_exposure-scanner.shop.example.com", [t.verifyToken]);
    await post(`/v1/targets/${t.id}/verify`);
    await drain();

    const [first] = (await get(`/v1/targets/${t.id}/scans`)).json().scans as { id: number }[];
    const scan = (await get(`/v1/scans/${first!.id}`)).json() as Record<string, unknown> & {
      findingList: { service: string; banner?: string }[];
    };
    expect(scan).toMatchObject({ status: "done", riskLevel: "critical", newFindings: 2, alert: "sent", report: { riskLevel: "critical" } });
    expect(scan.findingList.map((f) => [f.service, f.banner])).toEqual([
      ["Redis", "-NOAUTH Authentication required."],
      ["SSH", "SSH-2.0-OpenSSH_9.6"],
    ]);
    expect((scan.report as { summary: string }).summary).toContain("found 2 issues (1 critical, 1 medium)");
    expect((await get(`/v1/scans/${first!.id}`, otherKey)).statusCode).toBe(404);

    const delivered = alerts.at(-1)!;
    expect(delivered.headers["x-es-delivery"]).toBe(`scan-${first!.id}`);
    expect(delivered.headers["x-es-signature"]).toBe(
      `sha256=${sign(t.alertSecret!, Number(delivered.headers["x-es-timestamp"]), delivered.body)}`,
    );
    expect(JSON.parse(delivered.body)).toMatchObject({
      domain: "shop.example.com",
      newFindings: [{ severity: "critical" }, { severity: "medium" }],
    });

    // Nothing changed: the next scan alerts no one.
    const sent = alerts.length;
    expect((await post(`/v1/targets/${t.id}/scans`)).statusCode).toBe(202);
    await drain();
    expect(alerts.length).toBe(sent);
    // The owner closes Redis: the next report counts it as fixed.
    await new Promise<void>((r) => redis.close(() => r()));
    expect((await post(`/v1/targets/${t.id}/scans`)).statusCode).toBe(202);
    await drain();
    const list = (await get(`/v1/targets/${t.id}/scans`)).json().scans as { id: number; riskLevel: string; alert: string }[];
    expect(list.map((s) => [s.riskLevel, s.alert])).toEqual([
      ["medium", "none"],
      ["critical", "none"],
      ["critical", "sent"],
    ]);
    expect((await get(`/v1/scans/${list[0]!.id}`)).json().report.summary).toContain("Since the last scan: 0 new, 1 fixed.");
  });

  it("allows one queued scan per target, even under concurrent clicks", async () => {
    const t = await createTarget({ domain: "busy.example.com" });
    txt.set("_exposure-scanner.busy.example.com", [t.verifyToken]);
    await post(`/v1/targets/${t.id}/verify`);
    await drain();
    const codes = await Promise.all(Array.from({ length: 5 }, () => post(`/v1/targets/${t.id}/scans`).then((r) => r.statusCode)));
    expect(codes.sort()).toEqual([202, 409, 409, 409, 409]);
    expect(await scans.enqueueDue()).toBe(0);
    await drain();
  });

  it("records a failed alert without failing the scan, and lets only the lease holder record a result", async () => {
    const t = await createTarget({ domain: "down.example.com", alertUrl: "https://hooks.down.example.com/x" });
    txt.set("_exposure-scanner.down.example.com", [t.verifyToken]);
    await post(`/v1/targets/${t.id}/verify`);
    await scans.enqueueDue();
    const [first] = await scans.claim(1, 60_000);
    await pool.query("UPDATE scans SET locked_until = now() - interval '1 second' WHERE id = $1", [first!.id]);
    const [second] = await scans.claim(1, 60_000);
    expect(second).toMatchObject({ id: first!.id, attempts: 2 });
    await processScan(first!, deps());
    expect((await get(`/v1/scans/${first!.id}`)).json().status).toBe("running");
    // The alert host resolves nowhere real: delivery fails, the scan still completes.
    await processScan(second!, deps({ postAlert: (u, s, id, p) => postAlert(u, s, id, p, { allowPrivate: false, timeoutMs: 500 }) }));
    expect((await get(`/v1/scans/${first!.id}`)).json()).toMatchObject({ status: "done", alert: "failed" });
  });

  it("retries a crashing scan with backoff and gives up after the last attempt", async () => {
    const t = await createTarget({ domain: "crash.example.com" });
    txt.set("_exposure-scanner.crash.example.com", [t.verifyToken]);
    await post(`/v1/targets/${t.id}/verify`);
    let calls = 0;
    const broken = deps({ io: { ...deps().io, resolve: () => (calls++, Promise.reject(new Error("resolver exploded"))) } });
    await drain(broken);
    const [s] = (await get(`/v1/targets/${t.id}/scans`)).json().scans as { status: string; error: string }[];
    expect(s).toMatchObject({ status: "failed", error: "scan failed" });
    expect(calls).toBe(3);
  });

  it("replays an idempotent create without revealing the alert secret again", async () => {
    const h = { "idempotency-key": "create-target-1" };
    const first = await post("/v1/targets", { domain: "idem.example.com", alertUrl: hookUrl }, key, h, devApp);
    const again = await post("/v1/targets", { domain: "idem.example.com", alertUrl: hookUrl }, key, h, devApp);
    expect(first.statusCode).toBe(201);
    expect(again.json().id).toBe(first.json().id);
    expect(first.json().alertSecret).toMatch(/^whsec_/);
    expect(again.json().alertSecret).toBeUndefined();
  });

  it("reports readiness and metrics", async () => {
    expect((await inject(app, "/readyz")).json()).toEqual({ status: "ready" });
    expect((await inject(app, "/metrics")).body).toContain('dependency_up{dependency="postgres"} 1');
  });
});
