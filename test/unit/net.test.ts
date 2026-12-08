import { createServer, type Server } from "node:http";
import net, { type AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { assertSafeUrl, postAlert, sign } from "../../src/modules/alerts/webhook.js";
import { checkHttp, probeTcp } from "../../src/modules/scanning/net.js";

const listen = (s: net.Server | Server) => new Promise<number>((r) => s.listen(0, "127.0.0.1", () => r((s.address() as AddressInfo).port)));

describe("probeTcp", () => {
  const servers: net.Server[] = [];
  afterAll(() => servers.forEach((s) => s.close()));

  it("reads a service's banner, reports a silent open port, and a closed one", async () => {
    const ssh = net.createServer((c) => c.end("SSH-2.0-OpenSSH_9.6\r\nignored second line"));
    const silent = net.createServer(() => {});
    servers.push(ssh, silent);
    const [a, b] = [await listen(ssh), await listen(silent)];
    expect(await probeTcp("127.0.0.1", a, 1_000)).toEqual({ open: true, banner: "SSH-2.0-OpenSSH_9.6" });
    expect(await probeTcp("127.0.0.1", b, 300)).toEqual({ open: true });
    const closed = net.createServer();
    const port = await listen(closed);
    closed.close();
    expect(await probeTcp("127.0.0.1", port, 300)).toEqual({ open: false });
  });
});

describe("checkHttp", () => {
  it("returns the redirect location, or none when content is served, or null when unreachable", async () => {
    const s = createServer((req, res) =>
      req.headers.host === "redirect.test" ? res.writeHead(301, { location: "https://redirect.test/" }).end() : res.end("hi"),
    );
    const port = await listen(s);
    expect(await checkHttp("redirect.test", "127.0.0.1", 1_000, port)).toEqual({ location: "https://redirect.test/" });
    expect(await checkHttp("plain.test", "127.0.0.1", 1_000, port)).toEqual({});
    s.close();
    expect(await checkHttp("plain.test", "127.0.0.1", 500, port)).toBeNull();
  });
});

describe("alert webhooks", () => {
  let server: Server;
  let url = "";
  const got: { headers: Record<string, string | string[] | undefined>; body: string }[] = [];
  let status = 200;
  beforeAll(async () => {
    server = createServer((req, res) => {
      let body = "";
      req.on("data", (c: Buffer) => (body += c.toString()));
      req.on("end", () => {
        got.push({ headers: req.headers, body });
        res.writeHead(status).end();
      });
    });
    url = `http://127.0.0.1:${await listen(server)}/hook`;
  });
  afterAll(() => server.close());

  it("refuses http, credentials and private addresses outside dev", async () => {
    await expect(assertSafeUrl("http://hooks.example.com/x", false)).rejects.toThrow(/https/);
    await expect(assertSafeUrl("https://u:p@hooks.example.com/x", false)).rejects.toThrow(/credentials/);
    await expect(assertSafeUrl("https://127.0.0.1/x", false)).rejects.toThrow(/public address/);
    await expect(assertSafeUrl("https://[::1]/x", false)).rejects.toThrow(/public address/);
    await expect(postAlert("https://169.254.169.254/latest", "s", "d", {}, { allowPrivate: false, timeoutMs: 500 })).rejects.toMatchObject({
      retryable: false,
    });
  });

  it("signs the body with the target's secret and sends a delivery id", async () => {
    await postAlert(url, "whsec_test", "scan-9", { text: "hi" }, { allowPrivate: true, timeoutMs: 1_000 });
    const h = got.at(-1)!;
    expect(h.headers["x-es-delivery"]).toBe("scan-9");
    expect(h.headers["x-es-signature"]).toBe(`sha256=${sign("whsec_test", Number(h.headers["x-es-timestamp"]), h.body)}`);
  });

  it("marks 5xx retryable and 4xx not", async () => {
    status = 503;
    await expect(postAlert(url, "s", "d", {}, { allowPrivate: true, timeoutMs: 1_000 })).rejects.toMatchObject({ retryable: true });
    status = 400;
    await expect(postAlert(url, "s", "d", {}, { allowPrivate: true, timeoutMs: 1_000 })).rejects.toMatchObject({ retryable: false });
    status = 200;
  });
});
