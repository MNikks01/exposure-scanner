import { z } from "zod";

const ConfigSchema = z.object({
  DATABASE_URL: z.string().url(),
  HOST: z.string().default("0.0.0.0"),
  PORT: z.coerce.number().int().positive().default(3000),
  WORKER_PORT: z.coerce.number().int().positive().default(9091),
  LOG_LEVEL: z.enum(["fatal", "error", "warn", "info", "debug", "trace", "silent"]).default("info"),
  RATE_LIMIT_PER_MINUTE: z.coerce.number().int().positive().default(120),
  TRUST_PROXY: z.stringbool().default(false),
  /** On-demand scans per API key per hour: each one opens hundreds of connections to the customer's hosts. */
  SCAN_RATE_LIMIT_PER_HOUR: z.coerce.number().int().positive().default(20),
  /** Per-connection deadline for a port probe, TLS handshake or HTTP check. */
  PROBE_TIMEOUT_MS: z.coerce.number().int().min(100).max(30_000).default(3_000),
  /** Open connections per scan, so one scan cannot flood a small business's firewall. */
  SCAN_CONCURRENCY: z.coerce.number().int().min(1).max(200).default(20),
  /** Dev and CI only: scan private addresses (a local test host). Refused in production. */
  ALLOW_PRIVATE_TARGETS: z.stringbool().default(false),
  /** Dev and CI only: skip the DNS TXT ownership check. Refused in production. */
  SKIP_DOMAIN_VERIFICATION: z.stringbool().default(false),
  ALERT_TIMEOUT_MS: z.coerce.number().int().min(500).default(10_000),
  /** The report is written by Claude when a key is set; a template report is used otherwise. */
  ANTHROPIC_API_KEY: z.string().optional(),
  REPORT_MODEL: z.string().default("claude-opus-5-5"),
  LLM_TIMEOUT_MS: z.coerce.number().int().min(1000).default(120_000),
  WORKER_CONCURRENCY: z.coerce.number().int().min(1).max(64).default(4),
  JOB_MAX_ATTEMPTS: z.coerce.number().int().min(1).max(10).default(5),
  POLL_INTERVAL_MS: z.coerce.number().int().min(50).default(1000),
  DB_POOL_MAX: z.coerce.number().int().min(1).max(100).default(10),
  /** Server-side cap per SQL statement; a runaway query fails instead of holding a connection. */
  DB_STATEMENT_TIMEOUT_MS: z.coerce.number().int().min(100).default(10_000),
  /** Hard deadline for graceful shutdown before the process exits non-zero. */
  SHUTDOWN_TIMEOUT_MS: z.coerce.number().int().min(1000).default(15_000),
  /** Comma-separated browser origins allowed by CORS; unset means none. */
  CORS_ORIGINS: z
    .string()
    .default("")
    .transform((s) =>
      s
        .split(",")
        .map((o) => o.trim())
        .filter(Boolean),
    )
    .pipe(z.array(z.url())),
  /** Error tracking is off unless a Sentry DSN is set. */
  SENTRY_DSN: z.url().optional(),
  APP_ENV: z.enum(["development", "staging", "production"]).default("development"),
  /** Release identifier for error tracking; CI sets it to the git SHA. */
  GIT_SHA: z.string().max(64).optional(),
});

export type Config = z.infer<typeof ConfigSchema>;

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  // Compose passes unset optional variables as "", which must mean "not configured".
  const parsed = ConfigSchema.safeParse(Object.fromEntries(Object.entries(env).filter(([, v]) => v !== "")));
  if (!parsed.success) throw new Error(`Invalid configuration: ${z.prettifyError(parsed.error)}`);
  const c = parsed.data;
  if (c.APP_ENV === "production" && (c.ALLOW_PRIVATE_TARGETS || c.SKIP_DOMAIN_VERIFICATION))
    throw new Error("Invalid configuration: ALLOW_PRIVATE_TARGETS and SKIP_DOMAIN_VERIFICATION are refused in production");
  return c;
}
