import express from "express";
import type pg from "pg";
import type { Config } from "./config.js";
import { bearerAuth, createBaseApp, finish, perMinute } from "./lib/http.js";
import { idempotency } from "./lib/idempotency.js";
import { createMetrics, type Metrics } from "./lib/metrics.js";
import { ApiKeyRepository } from "./modules/auth/repository.js";
import { healthRoutes } from "./modules/health/routes.js";
import { resolveTxt as dnsTxt } from "./modules/scanning/net.js";
import { ScanRepository } from "./modules/scans/repository.js";
import { TargetRepository } from "./modules/targets/repository.js";
import { targetRoutes } from "./modules/targets/routes.js";

export interface AppDeps {
  config: Pick<
    Config,
    | "LOG_LEVEL"
    | "RATE_LIMIT_PER_MINUTE"
    | "SCAN_RATE_LIMIT_PER_HOUR"
    | "TRUST_PROXY"
    | "CORS_ORIGINS"
    | "ALLOW_PRIVATE_TARGETS"
    | "SKIP_DOMAIN_VERIFICATION"
  >;
  pool: pg.Pool;
  metrics?: Metrics;
  /** DNS TXT lookup for ownership checks; a test seam. */
  resolveTxt?: (name: string) => Promise<string[]>;
  /** True once shutdown has begun, so readiness fails while in-flight requests drain. */
  isShuttingDown?: () => boolean;
}

/** Composition root: wires modules together. HTTP lives in routes, logic in the scan job, SQL in repositories. */
export function buildApp({ config, pool, metrics = createMetrics(), resolveTxt = dnsTxt, isShuttingDown = () => false }: AppDeps) {
  const app = createBaseApp({
    logLevel: config.LOG_LEVEL,
    trustProxy: config.TRUST_PROXY,
    corsOrigins: config.CORS_ORIGINS,
    httpDuration: metrics.httpDuration,
  });
  const keys = new ApiKeyRepository(pool);
  const authenticate = bearerAuth((k) => keys.findActiveId(k));

  app.use(healthRoutes({ metrics, isShuttingDown, ping: () => pool.query("SELECT 1") }));
  app.use(perMinute(config.RATE_LIMIT_PER_MINUTE));
  app.use(express.json({ limit: "32kb" }));
  app.use(
    targetRoutes({
      repo: new TargetRepository(pool),
      scans: new ScanRepository(pool),
      authenticate,
      // The alert secret is shown once: an idempotent replay of a create must not return it again.
      idempotency: idempotency(pool, { omit: ["alertSecret"] }),
      // Each scan opens hundreds of connections to the customer's hosts, so manual scans are limited per key per hour.
      scanLimit: perMinute(config.SCAN_RATE_LIMIT_PER_HOUR, (_req, res) => `key:${res.locals.apiKeyId}`, 3_600_000),
      resolveTxt,
      allowPrivate: config.ALLOW_PRIVATE_TARGETS,
      skipVerification: config.SKIP_DOMAIN_VERIFICATION,
    }),
  );
  return finish(app);
}
