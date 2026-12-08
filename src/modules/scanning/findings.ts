import { createHash } from "node:crypto";
import { SEVERITY_ORDER, type PortRule, type Severity } from "./catalog.js";

export type FindingKind = "open_port" | "tls_expired" | "tls_expiring" | "tls_untrusted" | "http_no_https";

export interface Finding {
  kind: FindingKind;
  host: string;
  port: number;
  /** The addresses it was seen on (a host's IPv4 and IPv6 are one finding). */
  addresses: string[];
  service: string;
  severity: Severity;
  title: string;
  why: string;
  fix: string;
  /** The first line the service sent, if any, such as an SSH or Redis version: it says what is really listening. */
  banner?: string;
  fingerprint: string;
}

export const fingerprint = (kind: FindingKind, host: string, port: number) =>
  createHash("sha256").update(`${kind}\n${host}\n${port}`).digest("hex");

export const bySeverity = (a: { severity: Severity }, b: { severity: Severity }) =>
  SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity);

export function openPortFinding(host: string, address: string, rule: PortRule, banner: string | undefined): Finding {
  return {
    kind: "open_port",
    host,
    port: rule.port,
    addresses: [address],
    service: rule.service,
    severity: rule.severity,
    title: `${rule.service} is open to the internet on ${host}:${rule.port}`,
    why: rule.why,
    fix: rule.fix,
    ...(banner ? { banner } : {}),
    fingerprint: fingerprint("open_port", host, rule.port),
  };
}

export interface TlsInfo {
  /** The certificate is trusted and matches the host name. */
  authorized: boolean;
  error?: string;
  validTo: Date;
}

export const EXPIRY_WARNING_DAYS = 14;

/** Certificate problems a visitor's browser would show, worst first: expired, expiring soon, or not trusted for this name. */
export function tlsFindings(host: string, address: string, port: number, tls: TlsInfo, now: Date): Finding[] {
  const days = Math.floor((tls.validTo.getTime() - now.getTime()) / 86_400_000);
  const base = { host, port, addresses: [address], service: "HTTPS certificate" };
  if (days < 0)
    return [
      {
        ...base,
        kind: "tls_expired",
        severity: "critical",
        title: `The HTTPS certificate on ${host} expired ${-days} day${days === -1 ? "" : "s"} ago`,
        why: "Visitors see a full-page security warning and most will leave; some integrations stop working.",
        fix: "Renew the certificate now and turn on automatic renewal (for example Let's Encrypt or your host's managed certificates).",
        fingerprint: fingerprint("tls_expired", host, port),
      },
    ];
  const out: Finding[] = [];
  if (days < EXPIRY_WARNING_DAYS)
    out.push({
      ...base,
      kind: "tls_expiring",
      severity: "high",
      title: `The HTTPS certificate on ${host} expires in ${days} day${days === 1 ? "" : "s"}`,
      why: "When it expires, visitors get a security warning instead of your site.",
      fix: "Renew it and check that automatic renewal is working.",
      fingerprint: fingerprint("tls_expiring", host, port),
    });
  if (!tls.authorized)
    out.push({
      ...base,
      kind: "tls_untrusted",
      severity: "medium",
      title: `Browsers do not trust the HTTPS certificate on ${host}`,
      why: `Visitors see a security warning (${tls.error ?? "certificate not trusted"}).`,
      fix: "Install a certificate from a public authority that covers this exact host name, with its full chain.",
      fingerprint: fingerprint("tls_untrusted", host, port),
    });
  return out;
}

/** Plain HTTP that does not redirect to HTTPS: logins and forms on it travel unencrypted. */
export function httpFinding(host: string, address: string, location: string | undefined): Finding[] {
  if (location?.startsWith("https://")) return [];
  return [
    {
      kind: "http_no_https",
      host,
      port: 80,
      addresses: [address],
      service: "HTTP",
      severity: "medium",
      title: `${host} serves pages over plain HTTP without redirecting to HTTPS`,
      why: "Anything typed on those pages, including passwords, can be read on public Wi-Fi.",
      fix: "Redirect every HTTP request to HTTPS (a single setting on most hosts and CDNs).",
      fingerprint: fingerprint("http_no_https", host, 80),
    },
  ];
}

/** Findings new since the previous scan that are worth an alert (medium or worse). */
export function newFindings(current: Finding[], previous: Finding[] | null): Finding[] {
  const seen = new Set((previous ?? []).map((f) => f.fingerprint));
  return current.filter((f) => !seen.has(f.fingerprint) && SEVERITY_ORDER.indexOf(f.severity) <= SEVERITY_ORDER.indexOf("medium"));
}
