import type pg from "pg";
import { z } from "zod";
import type { PageQuery } from "../../lib/params.js";
import type { Finding } from "../scanning/findings.js";
import type { HostResult } from "../scanning/scan.js";
import { Report } from "./report.js";

type Status = "queued" | "running" | "done" | "failed";

interface ScanRow {
  id: string;
  target_id: string;
  trigger: "scheduled" | "manual";
  status: Status;
  created_at: Date;
  finished_at: Date | null;
  hosts: HostResult[] | null;
  findings: Finding[] | null;
  report: unknown;
  new_findings: number | null;
  alert_status: "none" | "sent" | "failed" | null;
  error: string | null;
}

const COLUMNS =
  "s.id, s.target_id, s.trigger, s.status, s.created_at, s.finished_at, s.hosts, s.findings, s.report, s.new_findings, s.alert_status, s.error";

const toSummary = (r: ScanRow) => ({
  id: Number(r.id),
  targetId: Number(r.target_id),
  trigger: r.trigger,
  status: r.status,
  createdAt: r.created_at.toISOString(),
  finishedAt: r.finished_at?.toISOString() ?? null,
  riskLevel: r.report === null ? null : Report.parse(r.report).riskLevel,
  findings: r.findings?.length ?? null,
  newFindings: r.new_findings,
  alert: r.alert_status,
  error: r.error,
});
const toScan = (r: ScanRow) => ({
  ...toSummary(r),
  report: r.report === null ? null : Report.parse(r.report),
  hosts: r.hosts,
  findingList: r.findings,
});

export interface ClaimedScan {
  id: number;
  attempts: number;
  target: { id: number; domain: string; hosts: string[]; alertUrl: string | null; alertSecret: string | null };
}

const ClaimRow = z.object({
  id: z.string(),
  attempts: z.number(),
  target_id: z.string(),
  domain: z.string(),
  hosts: z.array(z.string()),
  alert_url: z.string().nullable(),
  alert_secret: z.string().nullable(),
});

export interface ScanResultRecord {
  hosts: HostResult[];
  findings: Finding[];
  report: Report;
  newFindings: number;
  alert: "none" | "sent" | "failed";
}

export class ScanRepository {
  constructor(private readonly pool: pg.Pool) {}

  /** Queues a scan for every verified target that is due and moves its next run forward. A target with a scan in flight is skipped. */
  async enqueueDue(): Promise<number> {
    const { rowCount } = await this.pool.query(
      `WITH due AS (
         UPDATE targets SET next_scan_at = now() + make_interval(hours => interval_hours)
         WHERE id IN (SELECT id FROM targets WHERE verified_at IS NOT NULL AND next_scan_at <= now() ORDER BY next_scan_at LIMIT 500 FOR UPDATE SKIP LOCKED)
         RETURNING id
       )
       INSERT INTO scans (target_id, trigger) SELECT id, 'scheduled' FROM due
       ON CONFLICT (target_id) WHERE status IN ('queued', 'running') DO NOTHING`,
    );
    return rowCount ?? 0;
  }

  /** Queues a manual scan; undefined when one is already queued or running (the unique index decides, so concurrent clicks get one). */
  async enqueueManual(targetId: number): Promise<number | undefined> {
    const { rows } = await this.pool.query<{ id: string }>(
      `INSERT INTO scans (target_id, trigger) VALUES ($1, 'manual')
       ON CONFLICT (target_id) WHERE status IN ('queued', 'running') DO NOTHING RETURNING id`,
      [targetId],
    );
    return rows[0] ? Number(rows[0].id) : undefined;
  }

  async claim(limit: number, leaseMs: number): Promise<ClaimedScan[]> {
    const { rows } = await this.pool.query<Record<string, unknown>>(
      `WITH due AS (
         SELECT id FROM scans
         WHERE (status = 'queued' AND run_after <= now()) OR (status = 'running' AND locked_until < now())
         ORDER BY id LIMIT $1 FOR UPDATE SKIP LOCKED
       )
       UPDATE scans s SET status = 'running', attempts = s.attempts + 1, locked_until = now() + make_interval(secs => $2::float8 / 1000)
       FROM due, targets t
       WHERE s.id = due.id AND t.id = s.target_id
       RETURNING s.id, s.attempts, t.id AS target_id, t.domain, t.hosts, t.alert_url, t.alert_secret`,
      [limit, leaseMs],
    );
    return rows.map((raw) => {
      const r = ClaimRow.parse(raw);
      return {
        id: Number(r.id),
        attempts: r.attempts,
        target: { id: Number(r.target_id), domain: r.domain, hosts: r.hosts, alertUrl: r.alert_url, alertSecret: r.alert_secret },
      };
    });
  }

  /** The findings of the target's latest finished scan, to tell new findings from known ones. */
  async previousFindings(targetId: number): Promise<Finding[] | null> {
    const { rows } = await this.pool.query<{ findings: Finding[] }>(
      "SELECT findings FROM scans WHERE target_id = $1 AND status = 'done' ORDER BY id DESC LIMIT 1",
      [targetId],
    );
    return rows[0]?.findings ?? null;
  }

  /** Records the result only while this attempt still holds the lease. */
  async complete(s: ClaimedScan, r: ScanResultRecord): Promise<boolean> {
    const { rowCount } = await this.pool.query(
      `UPDATE scans SET status = 'done', locked_until = NULL, finished_at = now(), hosts = $3, findings = $4, report = $5, new_findings = $6,
         alert_status = $7, error = NULL
       WHERE id = $1 AND status = 'running' AND attempts = $2`,
      [s.id, s.attempts, JSON.stringify(r.hosts), JSON.stringify(r.findings), JSON.stringify(r.report), r.newFindings, r.alert],
    );
    return rowCount === 1;
  }

  async retry(s: ClaimedScan, delayMs: number, error: string) {
    await this.pool.query(
      `UPDATE scans SET status = 'queued', locked_until = NULL, error = $4, run_after = now() + make_interval(secs => $3::float8 / 1000)
       WHERE id = $1 AND status = 'running' AND attempts = $2`,
      [s.id, s.attempts, delayMs, error],
    );
  }

  async fail(s: ClaimedScan, error: string) {
    await this.pool.query(
      "UPDATE scans SET status = 'failed', locked_until = NULL, finished_at = now(), error = $3 WHERE id = $1 AND status = 'running' AND attempts = $2",
      [s.id, s.attempts, error],
    );
  }

  async list(targetId: number, page: PageQuery) {
    const { rows } = await this.pool.query<ScanRow>(
      `SELECT ${COLUMNS} FROM scans s WHERE s.target_id = $1 ORDER BY s.id DESC LIMIT $2 OFFSET $3`,
      [targetId, page.limit, page.offset],
    );
    return rows.map(toSummary);
  }

  async get(owner: number, id: number) {
    const { rows } = await this.pool.query<ScanRow>(
      `SELECT ${COLUMNS} FROM scans s JOIN targets t ON t.id = s.target_id WHERE s.id = $1 AND t.api_key_id = $2`,
      [id, owner],
    );
    return rows[0] && toScan(rows[0]);
  }

  async backlog(): Promise<number> {
    const { rows } = await this.pool.query<{ n: number }>("SELECT count(*)::int AS n FROM scans WHERE status IN ('queued', 'running')");
    return rows[0]!.n;
  }
}
