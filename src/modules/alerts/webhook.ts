import { createHmac } from "node:crypto";
import { lookup as dnsLookup, type LookupAddress } from "node:dns";
import https from "node:https";
import http from "node:http";
import { isIP } from "node:net";
import { isPrivateAddress, resolveHost } from "../scanning/net.js";

export class UnsafeUrlError extends Error {}

/** Alert URLs must be https and resolve to public addresses. allowPrivate (dev and CI only) also permits http and private hosts. */
export async function assertSafeUrl(raw: string, allowPrivate: boolean): Promise<URL> {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new UnsafeUrlError("alert url is not a valid URL");
  }
  if (url.username || url.password) throw new UnsafeUrlError("alert url must not contain credentials");
  if (url.protocol !== "https:" && !(allowPrivate && url.protocol === "http:")) throw new UnsafeUrlError("alert url must use https");
  if (allowPrivate) return url;
  const host = url.hostname.replace(/^\[|\]$/g, "");
  const addresses = isIP(host) ? [host] : await resolveHost(host);
  if (addresses.length === 0) throw new UnsafeUrlError("alert url host does not resolve");
  if (addresses.some(isPrivateAddress)) throw new UnsafeUrlError("alert url must resolve to a public address");
  return url;
}

export const sign = (secret: string, timestamp: number, body: string) =>
  createHmac("sha256", secret).update(`${timestamp}.${body}`).digest("hex");

export class AlertError extends Error {
  constructor(
    message: string,
    readonly retryable: boolean,
  ) {
    super(message);
  }
}

/**
 * POSTs a signed JSON alert. The private-address check runs again at connect time (DNS rebinding), redirects are not
 * followed, and the whole exchange has a hard deadline. The delivery id lets the receiver drop a repeated delivery.
 */
export async function postAlert(
  rawUrl: string,
  secret: string,
  deliveryId: string,
  payload: unknown,
  o: { allowPrivate: boolean; timeoutMs: number },
) {
  let url: URL;
  try {
    url = await assertSafeUrl(rawUrl, o.allowPrivate);
  } catch (err) {
    throw new AlertError(err instanceof Error ? err.message : "unsafe url", false);
  }
  const body = JSON.stringify(payload);
  const timestamp = Math.floor(Date.now() / 1000);
  const lookup = ((
    hostname: string,
    options: object,
    cb: (err: Error | null, address: string | LookupAddress[], family?: number) => void,
  ) =>
    dnsLookup(hostname, { ...options, all: true }, (err, list) => {
      if (err) return cb(err, []);
      if (!o.allowPrivate && list.some((a) => isPrivateAddress(a.address)))
        return cb(new UnsafeUrlError("resolved to a private address"), []);
      if ((options as { all?: boolean }).all) return cb(null, list);
      cb(null, list[0]!.address, list[0]!.family);
    })) as typeof dnsLookup;

  await new Promise<void>((resolve, reject) => {
    let settled = false;
    const fail = (err: AlertError) => {
      if (settled) return;
      settled = true;
      clearTimeout(deadline);
      req.destroy();
      reject(err);
    };
    const req = (url.protocol === "https:" ? https : http).request(
      url,
      {
        method: "POST",
        lookup,
        timeout: o.timeoutMs,
        headers: {
          "content-type": "application/json",
          "content-length": Buffer.byteLength(body),
          "user-agent": "exposure-scanner/0.1",
          "x-es-delivery": deliveryId,
          "x-es-timestamp": String(timestamp),
          "x-es-signature": `sha256=${sign(secret, timestamp, body)}`,
        },
      },
      (res) => {
        const status = res.statusCode ?? 0;
        res.resume();
        if (status < 200 || status >= 300)
          return fail(new AlertError(`alert endpoint returned ${status}`, status === 429 || status >= 500));
        settled = true;
        clearTimeout(deadline);
        resolve();
      },
    );
    const deadline = setTimeout(() => fail(new AlertError(`alert endpoint timed out after ${o.timeoutMs} ms`, true)), o.timeoutMs);
    req.on("error", (err) =>
      fail(err instanceof UnsafeUrlError ? new AlertError(err.message, false) : new AlertError("could not reach the alert endpoint", true)),
    );
    req.end(body);
  });
}

/** Escapes text for Slack mrkdwn so a host name or banner cannot mention @channel or add links. */
export const escapeSlack = (s: string) => s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
