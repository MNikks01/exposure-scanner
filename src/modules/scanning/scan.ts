import { PORTS, type PortRule } from "./catalog.js";
import { bySeverity, httpFinding, openPortFinding, tlsFindings, type Finding, type TlsInfo } from "./findings.js";

export interface ScanIo {
  resolve(host: string): Promise<string[]>;
  probe(address: string, port: number): Promise<{ open: boolean; banner?: string }>;
  tls(host: string, address: string, port: number): Promise<TlsInfo | null>;
  http(host: string, address: string): Promise<{ location?: string } | null>;
}

export interface ScanOptions {
  allowPrivate: boolean;
  isPrivate(address: string): boolean;
  concurrency: number;
  ports?: PortRule[];
  now?: Date;
}

export interface HostResult {
  host: string;
  addresses: string[];
  /** Why the host was not scanned: no DNS record, or only private addresses. */
  skipped?: string;
  open: number[];
}

export interface ScanResult {
  hosts: HostResult[];
  findings: Finding[];
  probes: number;
}

export const MAX_ADDRESSES_PER_HOST = 4;

/** Runs fn over items with at most `limit` in flight. */
async function eachLimit<T>(items: T[], limit: number, fn: (item: T) => Promise<void>) {
  let next = 0;
  await Promise.all(
    Array.from({ length: Math.min(limit, items.length) }, async () => {
      while (next < items.length) await fn(items[next++]!);
    }),
  );
}

/**
 * Scans hosts from the outside, as an attacker would see them: resolves each host, refuses private addresses (so a
 * customer's DNS cannot point the scanner at internal networks), connect-probes the catalog ports, then checks the TLS
 * certificate on 443 and the HTTPS redirect on 80. Findings for the same host and port on several addresses are merged.
 */
export async function scanHosts(hosts: string[], io: ScanIo, o: ScanOptions): Promise<ScanResult> {
  const ports = o.ports ?? PORTS;
  const results: HostResult[] = [];
  const jobs: { host: HostResult; address: string; rule: PortRule }[] = [];
  for (const host of hosts) {
    const all = (await io.resolve(host)).slice(0, MAX_ADDRESSES_PER_HOST);
    const addresses = o.allowPrivate ? all : all.filter((a) => !o.isPrivate(a));
    const r: HostResult = { host, addresses, open: [] };
    if (all.length === 0) r.skipped = "does not resolve";
    else if (addresses.length === 0) r.skipped = "resolves only to private addresses";
    results.push(r);
    for (const address of addresses) for (const rule of ports) jobs.push({ host: r, address, rule });
  }

  const found = new Map<string, Finding>();
  const add = (f: Finding) => {
    const seen = found.get(f.fingerprint);
    if (seen) seen.addresses = [...new Set([...seen.addresses, ...f.addresses])];
    else found.set(f.fingerprint, f);
  };
  const checked = new Set<string>();
  await eachLimit(jobs, o.concurrency, async ({ host, address, rule }) => {
    const p = await io.probe(address, rule.port);
    if (!p.open) return;
    if (!host.open.includes(rule.port)) host.open.push(rule.port);
    add(openPortFinding(host.host, address, rule, p.banner));
    // Certificate and redirect checks once per host and port, on the first address found open.
    const key = `${host.host}:${rule.port}`;
    if (checked.has(key) || (rule.port !== 443 && rule.port !== 80)) return;
    checked.add(key);
    if (rule.port === 443) {
      const t = await io.tls(host.host, address, 443);
      if (t) tlsFindings(host.host, address, 443, t, o.now ?? new Date()).forEach(add);
    } else {
      const h = await io.http(host.host, address);
      if (h) httpFinding(host.host, address, h.location).forEach(add);
    }
  });
  for (const r of results) r.open.sort((a, b) => a - b);
  return { hosts: results, findings: [...found.values()].sort(bySeverity), probes: jobs.length };
}
