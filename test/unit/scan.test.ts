import { describe, expect, it } from "vitest";
import { PORTS, type PortRule } from "../../src/modules/scanning/catalog.js";
import {
  EXPIRY_WARNING_DAYS,
  fingerprint,
  httpFinding,
  newFindings,
  tlsFindings,
  type Finding,
} from "../../src/modules/scanning/findings.js";
import { isPrivateAddress } from "../../src/modules/scanning/net.js";
import { scanHosts, type ScanIo } from "../../src/modules/scanning/scan.js";

const now = new Date("2026-12-01T00:00:00Z");
const days = (n: number) => new Date(now.getTime() + n * 86_400_000);

/** A fake internet: host → addresses, and address → open ports with banners. */
function fakeIo(dns: Record<string, string[]>, open: Record<string, Record<number, string | undefined>>, extra: Partial<ScanIo> = {}) {
  const probed: string[] = [];
  const io: ScanIo = {
    resolve: (h) => Promise.resolve(dns[h] ?? []),
    probe: (a, p) => {
      probed.push(`${a}:${p}`);
      const ports = open[a] ?? {};
      return Promise.resolve(p in ports ? { open: true, ...(ports[p] ? { banner: ports[p] } : {}) } : { open: false });
    },
    tls: () => Promise.resolve({ authorized: true, validTo: days(60) }),
    http: () => Promise.resolve({ location: "https://shop.example.com/" }),
    ...extra,
  };
  return { io, probed };
}
const opts = { allowPrivate: false, isPrivate: isPrivateAddress, concurrency: 5, now };

describe("scanHosts", () => {
  it("reports risky open ports worst first, merged across a host's addresses, with banners", async () => {
    const { io } = fakeIo(
      { "shop.example.com": ["203.0.113.5", "2001:db8::5"] },
      {
        "203.0.113.5": { 443: undefined, 6379: "-NOAUTH Authentication required.", 22: "SSH-2.0-OpenSSH_8.9" },
        "2001:db8::5": { 6379: undefined },
      },
    );
    const r = await scanHosts(["shop.example.com"], io, opts);
    expect(r.findings.map((f) => `${f.severity}:${f.service}`)).toEqual(["critical:Redis", "medium:SSH", "info:HTTPS"]);
    expect(r.findings[0]).toMatchObject({ addresses: ["203.0.113.5", "2001:db8::5"], banner: "-NOAUTH Authentication required." });
    expect(r.hosts[0]).toMatchObject({ open: [22, 443, 6379] });
    expect(r.probes).toBe(2 * PORTS.length);
  });

  it("refuses private addresses so customer DNS cannot aim the scanner at internal networks", async () => {
    const { io, probed } = fakeIo(
      { "internal.example.com": ["10.0.0.5", "127.0.0.1"], "gone.example.com": [], "mixed.example.com": ["192.168.1.1", "198.51.100.7"] },
      {},
    );
    const r = await scanHosts(["internal.example.com", "gone.example.com", "mixed.example.com"], io, opts);
    expect(r.hosts.map((h) => h.skipped)).toEqual(["resolves only to private addresses", "does not resolve", undefined]);
    expect(probed.every((p) => p.startsWith("198.51.100.7:"))).toBe(true);
  });

  it("checks the certificate on 443 and the redirect on 80 once per host", async () => {
    let tlsCalls = 0;
    const { io } = fakeIo(
      { "a.example.com": ["203.0.113.1", "203.0.113.2"] },
      { "203.0.113.1": { 80: undefined, 443: undefined }, "203.0.113.2": { 80: undefined, 443: undefined } },
      {
        tls: () => (tlsCalls++, Promise.resolve({ authorized: false, error: "self signed certificate", validTo: days(3) })),
        http: () => Promise.resolve({}),
      },
    );
    const r = await scanHosts(["a.example.com"], io, opts);
    expect(tlsCalls).toBe(1);
    expect(r.findings.map((f) => `${f.severity}:${f.kind}`).sort()).toEqual([
      "high:tls_expiring",
      "info:open_port",
      "info:open_port",
      "medium:http_no_https",
      "medium:tls_untrusted",
    ]);
    expect(r.findings[0]!.kind).toBe("tls_expiring");
  });

  it("never has more probes in flight than the concurrency limit", async () => {
    let inFlight = 0;
    let max = 0;
    const ports: PortRule[] = Array.from({ length: 30 }, (_, i) => ({ port: 1000 + i, service: "x", severity: "low", why: "", fix: "" }));
    const io: ScanIo = {
      resolve: () => Promise.resolve(["203.0.113.9"]),
      probe: async () => {
        max = Math.max(max, ++inFlight);
        await new Promise((r) => setTimeout(r, 2));
        inFlight--;
        return { open: false };
      },
      tls: () => Promise.resolve(null),
      http: () => Promise.resolve(null),
    };
    await scanHosts(["x.example.com"], io, { ...opts, concurrency: 4, ports });
    expect(max).toBe(4);
  });
});

describe("findings", () => {
  it("grades certificates: expired, expiring soon, untrusted", () => {
    expect(tlsFindings("a.com", "1.1.1.1", 443, { authorized: true, validTo: days(-2) }, now).map((f) => [f.kind, f.severity])).toEqual([
      ["tls_expired", "critical"],
    ]);
    expect(tlsFindings("a.com", "1.1.1.1", 443, { authorized: true, validTo: days(EXPIRY_WARNING_DAYS - 1) }, now)[0]!.title).toContain(
      "expires in 13 days",
    );
    expect(tlsFindings("a.com", "1.1.1.1", 443, { authorized: true, validTo: days(90) }, now)).toEqual([]);
    expect(
      tlsFindings("a.com", "1.1.1.1", 443, { authorized: false, error: "Hostname mismatch", validTo: days(90) }, now)[0]!.why,
    ).toContain("Hostname mismatch");
  });
  it("flags HTTP that does not redirect to HTTPS", () => {
    expect(httpFinding("a.com", "1.1.1.1", "https://a.com/")).toEqual([]);
    expect(httpFinding("a.com", "1.1.1.1", "http://a.com/login")).toHaveLength(1);
    expect(httpFinding("a.com", "1.1.1.1", undefined)).toHaveLength(1);
  });
  it("alerts only on medium-or-worse findings not seen in the previous scan", () => {
    const f = (kind: Finding["kind"], port: number, severity: Finding["severity"]) =>
      ({ kind, port, severity, host: "a.com", fingerprint: fingerprint(kind, "a.com", port) }) as Finding;
    const prev = [f("open_port", 22, "medium")];
    const cur = [f("open_port", 22, "medium"), f("open_port", 6379, "critical"), f("open_port", 25, "low")];
    expect(newFindings(cur, prev).map((x) => x.port)).toEqual([6379]);
    expect(newFindings(cur, null).map((x) => x.port)).toEqual([22, 6379]);
  });
  it("recognizes private and reserved addresses", () => {
    for (const ip of [
      "10.1.2.3",
      "127.0.0.1",
      "169.254.169.254",
      "172.20.0.1",
      "192.168.0.1",
      "100.64.0.1",
      "::1",
      "fe80::1",
      "fd00::1",
      "::ffff:10.0.0.1",
      "junk",
    ])
      expect(isPrivateAddress(ip), ip).toBe(true);
    for (const ip of ["8.8.8.8", "203.0.113.5", "2606:4700::1111"]) expect(isPrivateAddress(ip), ip).toBe(false);
  });
});
