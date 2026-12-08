import { z } from "zod";
import { SEVERITY_ORDER } from "../scanning/catalog.js";
import type { Finding } from "../scanning/findings.js";
import type { HostResult } from "../scanning/scan.js";

export const Report = z.object({
  riskLevel: z.enum(["critical", "high", "medium", "low", "none"]),
  /** Two to four sentences for a business owner, no jargon. */
  summary: z.string().min(1).max(1_500),
  actions: z.array(z.object({ title: z.string().min(1).max(200), fix: z.string().min(1).max(600) })).max(5),
});
export type Report = z.infer<typeof Report>;

export interface ReportFacts {
  domain: string;
  hosts: HostResult[];
  findings: Finding[];
  /** Findings that were not in the previous scan. */
  newCount: number;
  /** Findings from the previous scan that are gone. */
  fixedCount: number;
}

const plural = (n: number, w: string) => `${n} ${w}${n === 1 ? "" : "s"}`;

export function riskLevel(findings: Finding[]): Report["riskLevel"] {
  const worst = findings.map((f) => SEVERITY_ORDER.indexOf(f.severity)).sort((a, b) => a - b)[0];
  const level = worst === undefined ? undefined : SEVERITY_ORDER[worst];
  return !level || level === "info" ? "none" : level;
}

/** The report without a model: deterministic, and the fallback when the model fails. */
export function templateReport(f: ReportFacts): Report {
  const issues = f.findings.filter((x) => x.severity !== "info");
  const scanned = f.hosts.filter((h) => !h.skipped).length;
  const counts = SEVERITY_ORDER.slice(0, 4)
    .map((s) => [s, issues.filter((x) => x.severity === s).length] as const)
    .filter(([, n]) => n > 0)
    .map(([s, n]) => `${n} ${s}`)
    .join(", ");
  const summary = issues.length
    ? `We checked ${plural(scanned, "host")} on ${f.domain} from the internet and found ${plural(issues.length, "issue")} (${counts}). ` +
      `The most urgent: ${issues[0]!.title}. Fix the items below in order.`
    : `We checked ${plural(scanned, "host")} on ${f.domain} from the internet and found nothing risky exposed.`;
  const change = f.newCount || f.fixedCount ? ` Since the last scan: ${f.newCount} new, ${f.fixedCount} fixed.` : "";
  return {
    riskLevel: riskLevel(issues),
    summary: `${summary}${change}`.slice(0, 1_500),
    actions: issues.slice(0, 5).map((x) => ({ title: x.title.slice(0, 200), fix: x.fix.slice(0, 600) })),
  };
}
