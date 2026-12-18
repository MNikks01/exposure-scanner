# Exposure Scanner

Shows a small business what it exposes to the internet. It scans the business's own hosts on a schedule from the outside, as an attacker would, writes a plain-English risk report, and alerts when something new opens up.

![exposure-scanner demo](docs/demo.gif)

## Features

- **Targets:** a domain plus up to 10 hosts under it (default: the domain and `www`), scanned every `intervalHours` (default 24).
- **Ownership first:** nothing is scanned until the owner publishes the target's token as a TXT record on `_exposure-scanner.<domain>`. Hosts must sit under the verified domain, so a customer can't point the scanner at someone else.
- **Scanner:** resolves each host (up to 4 addresses) and connect-probes 24 ports that rarely belong on the internet: remote access (RDP, VNC, Telnet, SSH), databases and caches (Redis, MongoDB, Elasticsearch, MySQL, Postgres, MSSQL, CouchDB, Memcached), file sharing (SMB, FTP), the Docker and Kubernetes APIs, and admin-panel ports. It keeps the first line a service volunteers (such as an SSH or Redis banner), checks the HTTPS certificate on 443 (expired, expiring within 14 days, untrusted or wrong name), and checks that port 80 redirects to HTTPS.
- **Never scans private networks:** hosts that resolve to private, loopback, link-local or metadata addresses are skipped, so a customer's DNS can't aim the scanner inside a network.
- **Report:** a risk level, a two-to-four sentence summary in plain English, and up to five fixes in priority order, with counts of new and fixed issues since the last scan. Claude writes it with structured output when `ANTHROPIC_API_KEY` is set; otherwise, or if the model fails, a template writes it.
- **Alerts:** when a scan finds medium-or-worse issues that weren't in the previous scan, a signed JSON alert goes to the target's HTTPS `alertUrl`. The body has a Slack-escaped `text` field, so a Slack incoming webhook works as is.

| Endpoint                              | Auth           | Purpose                                                                             |
| ------------------------------------- | -------------- | ----------------------------------------------------------------------------------- |
| `POST /v1/targets`                    | Bearer API key | Add a target; returns the TXT record to publish and, once, the alert signing secret |
| `GET /v1/targets`, `/v1/targets/:id`  | Bearer API key | Your targets, paginated                                                             |
| `POST /v1/targets/:id/verify`         | Bearer API key | Check the TXT record; on success the first scan is queued                           |
| `POST /v1/targets/:id/scans`          | Bearer API key | Scan now (202; 409 while one is queued or running). Limited per key per hour        |
| `GET /v1/targets/:id/scans`           | Bearer API key | Scan history with risk level, finding counts and alert status                       |
| `GET /v1/scans/:id`                   | Bearer API key | One scan: report, hosts and every finding                                           |
| `GET /healthz`, `/readyz`, `/metrics` | no             | Liveness, DB readiness, Prometheus (worker: `:9091/healthz`, `:9091/metrics`)       |

Alerts carry `x-es-delivery` (the same id on every retry, so receivers can drop repeats), `x-es-timestamp` and `x-es-signature: sha256=HMAC(secret, "<timestamp>.<body>")`.

## Run

```bash
cp .env.example .env          # set POSTGRES_PASSWORD; optionally ANTHROPIC_API_KEY
docker compose up -d --build  # postgres, api on :3000, worker
docker compose exec api node dist/keys.js my-team   # prints an API key once
curl -X POST localhost:3000/v1/targets -H "authorization: Bearer esk_..." -H "content-type: application/json" \
  -d '{"domain":"example.com","alertUrl":"https://hooks.slack.com/services/..."}'
# publish the returned TXT record, then:
curl -X POST localhost:3000/v1/targets/1/verify -H "authorization: Bearer esk_..."
```

To try it without a domain, set `ALLOW_PRIVATE_TARGETS=true` and `SKIP_DOMAIN_VERIFICATION=true` in `.env` (both refused when `APP_ENV=production`), start `docker compose --profile dev up -d --build`, and add the target `{"domain":"exposed-host"}`: a deliberately exposed container with Redis and the Docker API open.

Development needs Node 24, pnpm 12 and Docker:

```bash
pnpm install && pnpm lint && pnpm typecheck && pnpm build
DATABASE_URL=postgres://postgres:postgres@localhost:5432/postgres pnpm test   # integration tests skip without it
k6 run -e API_KEY=esk_... load/k6.js   # run the API with SKIP_DOMAIN_VERIFICATION=true and RATE_LIMIT_PER_MINUTE raised
```

## Tech

TypeScript (ESM, strict), Express 5 with helmet, express-rate-limit and pino-http, Postgres 17, Node's `net`, `tls`, `http` and `dns` for probing, the Anthropic TypeScript SDK, zod, prom-client, Vitest + supertest, k6. The API and the worker share one image. The worker queues due scans and claims them from Postgres with `FOR UPDATE SKIP LOCKED`, so replicas are safe. No frontend: the report is read through the API and arrives as alerts in Slack or any webhook.

```
src/modules/scanning/  port catalog, probes (TCP, TLS, HTTP, DNS), the scan engine and finding rules
src/modules/scans/     scan queue and history, the scan job, reports (template and Claude)
src/modules/targets/   targets, DNS TXT ownership check, routes
src/modules/alerts/    signed, SSRF-guarded webhook delivery
src/modules/auth/, health/   hashed API keys; /healthz, /readyz, /metrics
src/dev/exposed-host.ts      a deliberately exposed service for dev and CI
src/lib/               Express setup, pool, migrations, lifecycle, metrics, idempotency, error tracking
ops/prometheus/        scrape config, p95/p99 recording rules, alerts
scripts/               smoke.sh, backup.sh, restore.sh, backup-restore-test.sh
```

**Type safety:** strict with `noUncheckedIndexedAccess`; typescript-eslint type-checked rules; every query has a typed row or a zod-parsed one; zod validates env, inputs, stored reports and the model's output. The scan engine takes its network calls as an interface, so it is unit-tested against a fake internet.

**Reliability:**

- **One scan at a time per target:** a partial unique index on queued and running scans means a schedule tick and repeated "scan now" clicks produce one scan (tested with 5 concurrent requests).
- **Leases:** a scan records its result only while it still holds its lease (checked by attempt number). The lease covers the worst case: every probe timing out, the model call with retries and three alert attempts.
- **Retries:** a crashed scan is retried with exponential backoff up to `JOB_MAX_ATTEMPTS` (5). Alert delivery is retried 3 times inside the job, only on timeouts, connection errors, 429 and 5xx; a failed alert is recorded and doesn't fail the scan. Claude calls retry twice in the SDK.
- **Pacing and timeouts:** at most `SCAN_CONCURRENCY` (20) open connections per scan, each with a `PROBE_TIMEOUT_MS` (3 s) deadline. Alerts 10 s, Claude 120 s, SQL statements 10 s, plus HTTP server timeouts.
- **Shutdown:** the API fails readiness, drains, closes sockets and the pool under a hard deadline. The worker stops claiming, lets running scans finish, then exits; a scan cut off keeps its lease and is reclaimed.
- **Database pool:** the API keeps up to 10 connections and the worker up to `WORKER_CONCURRENCY + 2` (6). Keep API replicas × 10 + workers × 6 below Postgres `max_connections`.

**Monitoring:** per-route latency, `dependency_up` and latency for Postgres, Anthropic and alert endpoints, `scans_total{outcome}`, `findings_total{severity}`, `alerts_total{outcome}`, the scan backlog and the worker's last loop. Alerts: API or worker down, 5xx above 2%, p99 above 1 s, failing dependency, stalled worker, backlog, more than 10% of scans failing, more than 20% of alert deliveries failing. Start Prometheus with `docker compose --profile monitoring up` (port 9090). Set `SENTRY_DSN` to report this service's own 5xx errors and crashes. In production watch `WorkerStalled` (scheduled scans stop) and `AlertsFailing` (customers stop hearing about new exposures).

**Backups, staging and rollback:** `scripts/backup.sh` / `restore.sh` wrap `pg_dump` / `pg_restore`, and `backup-restore-test.sh` restores into a scratch database and compares row counts. `scripts/smoke.sh <base-url> <api-key> [domain]` creates a target (with an idempotent retry), verifies it, waits for the first scan and checks the report names the exposed Redis and Docker API. CI runs both against the Compose stack with the `exposed-host` service, then checks a graceful stop exits 0. Images are tagged with the git SHA; migrations are additive, so the previous image still runs.

**Security:**

- **Scanning safely:** only verified domains, only hosts under them, never private or reserved addresses, connect probes only (no exploits, no login attempts), paced per scan, and manual scans limited to `SCAN_RATE_LIMIT_PER_HOUR` per key. The dev switches that relax this refuse to start in production.
- **Keys and secrets:** API keys are random and stored as SHA-256. The alert signing secret is shown once, and an idempotent replay of the create omits it.
- **Outbound alerts:** HTTPS only; private, loopback, link-local and metadata addresses are refused when the target is created and again at connect time (DNS rebinding); no redirects; every body is HMAC-signed.
- **Output:** host names, titles and banners are escaped for Slack, so a banner can't mention `@channel` or add links. The model sees the findings wrapped and escaped as untrusted data, since banners come from the scanned machines.
- **HTTP:** helmet headers; CORS limited to `CORS_ORIGINS` (none by default); per-IP limits and the per-key scan limit; 32 KB body limit; authorization and idempotency headers redacted from logs; one error handler hides 5xx details.
- **Runtime and CI:** non-root, read-only containers with all capabilities dropped; CI runs `pnpm audit`, the circular-dependency check, lint, typecheck, build, tests against Postgres, `promtool`, the end-to-end stack check and a Trivy scan of the SHA-tagged image. CodeQL and Dependabot are on.

**Measured** on an M-series laptop, API on the host, Postgres in Docker: 50 dashboard users (three reads each, with think time) plus 20 new targets/s for 40 s gave 11,491 requests, 0 errors, p95 47 ms for reads and 19 ms for creates. With all 50 users starting in the same instant, about 0.1% of connections were reset: 150 simultaneous connects overflow macOS's listen backlog (`somaxconn` 128), so the script ramps users over 5 s. The Compose smoke test, including a full scan of `exposed-host` (one host, 24 ports), finished in under 2 s; the worst case for a target, with every probe timing out, is about 2.5 minutes.

## Tradeoffs

- **A fixed list of 24 ports, not a full port scan.** It covers the services that cause most SMB breaches and keeps a scan to seconds and polite on the customer's firewall. A risky service on an unusual port is missed.
- **Banners are reported, not fingerprinted.** No CVE lookup by version yet.
- **No subdomain discovery.** The customer lists the hosts; certificate-transparency discovery would be the next step.
- **IPv6 is probed only if the scanner's own network can reach it.**
- **One alert channel per target**, and alerts fire for new findings only; there is no daily digest of unchanged issues.
- **The live Claude call was not run here** because no API key was available. It is covered by tests with the model disabled and the prompt checked for escaping.
- **No frontend.** The report lives in the API and alerts; a dashboard would come with the first paying customer.
- **In-memory rate limits** apply per instance.
