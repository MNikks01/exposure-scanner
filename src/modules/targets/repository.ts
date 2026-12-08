import { randomBytes } from "node:crypto";
import type pg from "pg";
import type { PageQuery } from "../../lib/params.js";
import type { NewTarget } from "./schemas.js";

interface TargetRow {
  id: string;
  domain: string;
  hosts: string[];
  verify_token: string;
  verified_at: Date | null;
  interval_hours: number;
  next_scan_at: Date;
  alert_url: string | null;
  created_at: Date;
}

const toTarget = (r: TargetRow) => ({
  id: Number(r.id),
  domain: r.domain,
  hosts: r.hosts,
  verified: r.verified_at !== null,
  verifiedAt: r.verified_at?.toISOString() ?? null,
  /** Publish this as a TXT record on `_exposure-scanner.<domain>` to prove ownership. */
  verifyToken: r.verify_token,
  intervalHours: r.interval_hours,
  nextScanAt: r.verified_at ? r.next_scan_at.toISOString() : null,
  alertUrl: r.alert_url,
  createdAt: r.created_at.toISOString(),
});
export type Target = ReturnType<typeof toTarget>;

const COLUMNS = "id, domain, hosts, verify_token, verified_at, interval_hours, next_scan_at, alert_url, created_at";

export class TargetRepository {
  constructor(private readonly pool: pg.Pool) {}

  /** The alert signing secret is returned once and never again. */
  async create(owner: number, t: NewTarget): Promise<Target & { alertSecret?: string }> {
    const token = `es-verify=${randomBytes(18).toString("base64url")}`;
    const secret = t.alertUrl ? `whsec_${randomBytes(24).toString("base64url")}` : null;
    const { rows } = await this.pool.query<TargetRow>(
      `INSERT INTO targets (api_key_id, domain, hosts, verify_token, interval_hours, alert_url, alert_secret)
       VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING ${COLUMNS}`,
      [owner, t.domain, t.hosts, token, t.intervalHours, t.alertUrl ?? null, secret],
    );
    return { ...toTarget(rows[0]!), ...(secret ? { alertSecret: secret } : {}) };
  }

  async get(owner: number, id: number): Promise<Target | undefined> {
    const { rows } = await this.pool.query<TargetRow>(`SELECT ${COLUMNS} FROM targets WHERE id = $1 AND api_key_id = $2`, [id, owner]);
    return rows[0] && toTarget(rows[0]);
  }

  async list(owner: number, page: PageQuery): Promise<Target[]> {
    const { rows } = await this.pool.query<TargetRow>(
      `SELECT ${COLUMNS} FROM targets WHERE api_key_id = $1 ORDER BY id DESC LIMIT $2 OFFSET $3`,
      [owner, page.limit, page.offset],
    );
    return rows.map(toTarget);
  }

  /** Marks the target verified and due now, so its first scan starts at the worker's next tick. */
  async markVerified(owner: number, id: number): Promise<Target | undefined> {
    const { rows } = await this.pool.query<TargetRow>(
      `UPDATE targets SET verified_at = COALESCE(verified_at, now()), next_scan_at = CASE WHEN verified_at IS NULL THEN now() ELSE next_scan_at END
       WHERE id = $1 AND api_key_id = $2 RETURNING ${COLUMNS}`,
      [id, owner],
    );
    return rows[0] && toTarget(rows[0]);
  }
}
