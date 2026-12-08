import { promises as dns } from "node:dns";
import http from "node:http";
import { BlockList, isIP, Socket } from "node:net";
import tls from "node:tls";
import type { TlsInfo } from "./findings.js";

const blocked = new BlockList();
for (const [net, prefix] of [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.0.0.0", 24],
  ["192.168.0.0", 16],
  ["198.18.0.0", 15],
  ["224.0.0.0", 4],
  ["240.0.0.0", 4],
] as const)
  blocked.addSubnet(net, prefix, "ipv4");
for (const [net, prefix] of [
  ["::", 128],
  ["::1", 128],
  ["fc00::", 7],
  ["fe80::", 10],
  ["ff00::", 8],
  ["64:ff9b::", 96],
] as const)
  blocked.addSubnet(net, prefix, "ipv6");

/** True for loopback, private, link-local (cloud metadata), CGNAT, multicast and reserved addresses, including IPv4-mapped IPv6. */
export function isPrivateAddress(ip: string): boolean {
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(ip);
  if (mapped) return blocked.check(mapped[1]!, "ipv4");
  const family = isIP(ip);
  if (family === 0) return true;
  return blocked.check(ip, family === 4 ? "ipv4" : "ipv6");
}

/** A host's A and AAAA addresses (none if it does not resolve). */
export async function resolveHost(host: string): Promise<string[]> {
  if (isIP(host)) return [host];
  const list = await dns.lookup(host, { all: true }).catch(() => []);
  return [...new Set(list.map((a) => a.address))];
}

export const resolveTxt = (name: string): Promise<string[]> =>
  dns.resolveTxt(name).then(
    (records) => records.map((r) => r.join("")),
    () => [],
  );

const printable = (b: Buffer) =>
  b
    .toString("latin1")
    .split(/\r?\n/)[0]!
    .replace(/[^\x20-\x7e]/g, "")
    .slice(0, 120);

/** A TCP connect probe: open or not, plus the first line the service volunteers within a second (SSH, FTP, Redis errors). */
export function probeTcp(address: string, port: number, timeoutMs: number): Promise<{ open: boolean; banner?: string }> {
  return new Promise((resolve) => {
    const socket = new Socket();
    let open = false;
    const done = (banner?: string) => {
      socket.destroy();
      resolve(open ? { open, ...(banner ? { banner } : {}) } : { open });
    };
    socket.setTimeout(timeoutMs, () => done());
    socket.once("error", () => done());
    socket.once("connect", () => {
      open = true;
      socket.setTimeout(Math.min(1_000, timeoutMs), () => done());
    });
    socket.once("data", (d: Buffer) => done(printable(d) || undefined));
    socket.connect({ host: address, port });
  });
}

/** The certificate a visitor would get for host, connecting to one of its addresses. */
export function checkTls(host: string, address: string, port: number, timeoutMs: number): Promise<TlsInfo | null> {
  return new Promise((resolve) => {
    const socket = tls.connect({
      host: address,
      port,
      servername: isIP(host) ? undefined : host,
      rejectUnauthorized: false,
      timeout: timeoutMs,
    });
    const done = (v: TlsInfo | null) => {
      socket.destroy();
      resolve(v);
    };
    socket.once("secureConnect", () => {
      const cert = socket.getPeerCertificate();
      if (!cert.valid_to) return done(null);
      // authorized is false for an untrusted chain; a name mismatch is checked separately because rejectUnauthorized is off.
      const nameError = tls.checkServerIdentity(host, cert);
      const error = socket.authorizationError ? String(socket.authorizationError) : nameError?.message;
      done({ authorized: socket.authorized && !nameError, ...(error ? { error } : {}), validTo: new Date(cert.valid_to) });
    });
    socket.once("timeout", () => done(null));
    socket.once("error", () => done(null));
  });
}

/** Where a plain-HTTP request for the host's home page goes: the Location of a redirect, or undefined if it serves content. */
export function checkHttp(host: string, address: string, timeoutMs: number, port = 80): Promise<{ location?: string } | null> {
  return new Promise((resolve) => {
    const req = http.request(
      { host: address, port, path: "/", method: "GET", headers: { host, "user-agent": "exposure-scanner/0.1" }, timeout: timeoutMs },
      (res) => {
        const status = res.statusCode ?? 0;
        res.resume();
        req.destroy();
        resolve(status >= 300 && status < 400 && res.headers.location ? { location: res.headers.location } : {});
      },
    );
    req.once("timeout", () => {
      req.destroy();
      resolve(null);
    });
    req.once("error", () => resolve(null));
    req.end();
  });
}
