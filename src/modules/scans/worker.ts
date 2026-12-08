import { setTimeout as sleep } from "node:timers/promises";
import type { Metrics } from "../../lib/metrics.js";
import { backoffMs } from "../../lib/retry.js";
import { AlertError, escapeSlack } from "../alerts/webhook.js";
import { newFindings, type Finding } from "../scanning/findings.js";
import { scanHosts, type ScanIo, type ScanOptions } from "../scanning/scan.js";
import type { ReportWriter } from "./llm.js";
import { templateReport, type Report } from "./report.js";
import type { ClaimedScan, ScanRepository } from "./repository.js";

export type PostAlert = (url: string, secret: string, deliveryId: string, payload: unknown) => Promise<void>;

export interface ScanWorkerDeps {
  repo: ScanRepository;
  io: ScanIo;
  scan: Omit<ScanOptions, "now">;
  writer: ReportWriter;
  postAlert: PostAlert;
  metrics: Metrics;
  log: { warn(obj: object, msg: string): void; error(obj: object, msg: string): void };
  maxAttempts: number;
  alertAttempts?: number;
  random?: () => number;
}

/** The alert body: `text` makes it a valid Slack incoming-webhook message; the rest is for other receivers. */
export function alertPayload(s: ClaimedScan, added: Finding[], report: Report) {
  const lines = added.slice(0, 10).map((f) => `• [${f.severity}] ${escapeSlack(f.title)}`);
  return {
    text: [
      `*${added.length} new exposure${added.length === 1 ? "" : "s"} on ${escapeSlack(s.target.domain)}* (risk: ${report.riskLevel})`,
      ...lines,
    ].join("\n"),
    scanId: s.id,
    targetId: s.target.id,
    domain: s.target.domain,
    riskLevel: report.riskLevel,
    newFindings: added.map(({ kind, host, port, severity, title, fix }) => ({ kind, host, port, severity, title, fix })),
  };
}

/**
 * Scans one target, writes the report (Claude, or the template without a key or when the model fails) and alerts on
 * findings new since the last scan. The alert is retried a few times inside the job, with a stable delivery id so the
 * receiver can drop repeats; a failed alert is recorded and does not fail the scan.
 */
export async function processScan(s: ClaimedScan, d: ScanWorkerDeps): Promise<void> {
  if (s.attempts > d.maxAttempts) return d.repo.fail(s, `gave up after ${d.maxAttempts} attempts`);
  try {
    const result = await scanHosts(s.target.hosts, d.io, d.scan);
    const previous = await d.repo.previousFindings(s.target.id);
    const added = newFindings(result.findings, previous);
    const current = new Set(result.findings.map((f) => f.fingerprint));
    const facts = {
      domain: s.target.domain,
      hosts: result.hosts,
      findings: result.findings,
      newCount:
        previous === null
          ? result.findings.length
          : result.findings.filter((f) => !previous.some((p) => p.fingerprint === f.fingerprint)).length,
      fixedCount: (previous ?? []).filter((p) => !current.has(p.fingerprint)).length,
    };
    let report = templateReport(facts);
    if (d.writer.enabled)
      try {
        report = await d.metrics.track("anthropic", () => d.writer.write(facts));
      } catch (err) {
        d.log.warn({ err, scanId: s.id }, "model report failed; using the template");
      }

    let alert: "none" | "sent" | "failed" = "none";
    if (added.length && s.target.alertUrl && s.target.alertSecret) {
      alert = "failed";
      const attempts = d.alertAttempts ?? 3;
      for (let i = 1; i <= attempts; i++) {
        try {
          await d.metrics.track("alert", () =>
            d.postAlert(s.target.alertUrl!, s.target.alertSecret!, `scan-${s.id}`, alertPayload(s, added, report)),
          );
          alert = "sent";
          break;
        } catch (err) {
          if (!(err instanceof AlertError) || !err.retryable || i === attempts) {
            d.log.warn({ err, scanId: s.id }, "alert delivery failed");
            break;
          }
          await sleep(backoffMs(i, d.random));
        }
      }
      d.metrics.alerts.inc({ outcome: alert });
    }

    if (!(await d.repo.complete(s, { hosts: result.hosts, findings: result.findings, report, newFindings: added.length, alert }))) return;
    d.metrics.scans.inc({ outcome: "done" });
    for (const f of result.findings) d.metrics.findings.inc({ severity: f.severity });
  } catch (err) {
    d.log.error({ err, scanId: s.id }, "scan failed");
    if (s.attempts >= d.maxAttempts) {
      await d.repo.fail(s, "scan failed");
      d.metrics.scans.inc({ outcome: "failed" });
    } else await d.repo.retry(s, backoffMs(s.attempts, d.random), "scan failed; retrying");
  }
}
